package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/osupdate"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/statedir"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/updater"
)

// Updates of the operating system (docs/os-updates.md).

func osUpdateConfig(o config.OSUpdatesConfig) osupdate.Config {
	o = o.WithDefaults()
	c := osupdate.Config{Mode: o.Mode, Days: o.Days, Time: o.Time, Security: o.Scope == "security", Reboot: o.Reboot == "if-needed"}
	s, err := osupdate.ParseSchedule(o.Days, o.Time)
	if err != nil { // checked when the setting is stored
		slog.Warn("os update: plan ignored", "error", err)
		c.Mode = osupdate.ModeNotify
	}
	c.Schedule = s
	return c
}

// newOSUpdater wires the manager. pass is the config password in use.
func newOSUpdater(cfgPath string, cfg *config.Config, upd *updater.Updater, db *store.Store, pass string) *osupdate.Manager {
	live := *cfg
	if db != nil {
		applyStoredSettings(db, &live)
	}
	m := osupdate.NewManager(osUpdateConfig(live.Updates.OS))
	m.Hold = func() string {
		if stack.Panicked() {
			return "emergency lockdown"
		}
		if st := upd.State(); st.Busy != "" || st.RestartNeeded {
			return "MPVPN is updating itself"
		}
		return ""
	}
	// Without the password in vault.env the box would come back locked, with
	// the kill switch closed: nobody could reach it from outside.
	typed := pass != "" && config.PasswordFromFile(cfgPath) == ""
	m.RebootBlock = func() string {
		if _, err := os.Stat("/etc/mpvpn-ramdisk-release"); err == nil {
			return "ramdisk"
		}
		if typed {
			return "vault"
		}
		return ""
	}
	m.Image = func(ctx context.Context) error {
		st, err := upd.CheckNow(ctx)
		if err != nil || !st.Available {
			return err
		}
		if st.Mode == updater.ModeManual {
			return fmt.Errorf("this box cannot install updates itself: %s", st.Note)
		}
		return upd.Apply(ctx)
	}
	m.Audit = func(msg string) {
		if db != nil {
			_ = db.LogAudit("update", "system", "0", msg)
		}
	}
	return m
}

// runOSUpdateJob is the process that runs the package manager for the service.
func runOSUpdateJob(arg string) int {
	j, err := osupdate.ParseJob(arg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Hour)
	defer cancel()
	if err := osupdate.NewWorker().Run(ctx, j); err != nil {
		fmt.Fprintln(os.Stderr, "os update:", err)
		return 1
	}
	return 0
}

// CLI: mpvpn-pro -os-update-check / -os-update-apply.
func runOSUpdateCLI(cfgPath string, apply bool) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "run as root (sudo / doas)")
		return 1
	}
	w := osupdate.NewWorker()
	w.Out = os.Stdout
	fmt.Printf("system:    %s (%s)\n", w.OS.Name, w.OS.Manager)
	if !w.OS.Supported(time.Now()) {
		fmt.Printf("WARNING:   this release gets no security updates since %s – upgrade the distribution\n", w.OS.SupportEnd)
	}
	switch w.OS.Note {
	case "image":
		fmt.Println("the system is part of the MPVPN image – run: mpvpn-pro -update-check")
		return 0
	case "openwrt":
		fmt.Println("OpenWrt: update the firmware (sysupgrade); upgrading single packages can break the device")
	case "diskless":
		fmt.Println("the system runs from RAM – upgraded packages are gone after a reboot; renew the boot medium")
	case "ostree":
		fmt.Println("image-based system – use its own update tool")
		return 0
	case "unattended":
		fmt.Println("note:      unattended-upgrades is active and also installs updates")
	}
	j := osupdate.Job{Kind: osupdate.JobCheck, Security: osUpdateSecurityOnly(cfgPath)}
	if apply {
		j.Kind = osupdate.JobInstall
	}
	err := w.Run(context.Background(), j)
	r := w.Result()
	if err != nil {
		fmt.Fprintln(os.Stderr, "os update:", err)
	}
	if apply && len(r.Installed) > 0 {
		fmt.Printf("\ninstalled: %d\n", len(r.Installed))
	}
	n, sec := osupdate.Count(r.Packages)
	if err == nil || n > 0 {
		fmt.Printf("waiting:   %d", n)
		if w.OS.SecurityInfo {
			fmt.Printf(" (%d security)", sec)
		}
		fmt.Println()
	}
	for _, p := range r.Packages {
		mark, old := " ", p.Old
		if p.Security {
			mark = "!"
		}
		if old == "" {
			old = "(new)"
		}
		fmt.Printf("  %s %s  %s -> %s\n", mark, p.Name, old, p.New)
	}
	for _, x := range r.Reboot {
		fmt.Printf("reboot needed: %s %s\n", map[string]string{"system": "requested by the distribution", "kernel": "new kernel", "modules": "modules of the running kernel were replaced:", "libs": "old libraries still in use by"}[x.Code], x.Detail)
	}
	if err != nil {
		return 1
	}
	if !apply && n > 0 && w.OS.Kind == osupdate.KindPackages {
		fmt.Println("run: mpvpn-pro -os-update-apply")
	}
	return 0
}

// osUpdateSecurityOnly reads os_update_scope; all updates when the
// configuration cannot be read.
func osUpdateSecurityOnly(cfgPath string) bool {
	cfg, err := config.LoadWithPassword(cfgPath, config.PasswordFromEnv(cfgPath))
	if err != nil {
		return false
	}
	dbPath := adminDBPath(cfgPath, "")
	if dbPath == "" {
		dbPath = cfg.Admin.DBPath
	}
	if _, err := os.Stat(dbPath); err == nil {
		if db, err := store.Open(dbPath); err == nil {
			defer db.Close()
			if v, _ := db.GetSetting("os_update_scope"); v != "" {
				return v == "security"
			}
		}
	}
	return cfg.Updates.OS.WithDefaults().Scope == "security"
}

// runOSUpdatePlan: mpvpn-pro -os-update-plan "2026-12-30 03:00" | off | show.
func runOSUpdatePlan(arg string) int {
	dir := statedir.Dir()
	switch arg {
	case "show":
		if t, err := osupdate.ReadPlan(dir); err == nil {
			fmt.Println("planned:", t.Local().Format("2006-01-02 15:04 MST"))
		} else {
			fmt.Println("nothing planned")
		}
		return 0
	case "off":
		if err := osupdate.WritePlan(dir, time.Time{}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println("plan removed")
		return 0
	}
	if o := osupdate.Detect("/"); o.Kind == osupdate.KindManual {
		fmt.Fprintln(os.Stderr, "updates cannot be installed on this system:", o.Name)
		return 1
	}
	t, err := osupdate.ParsePlan(arg, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if err := osupdate.WritePlan(dir, t); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println("planned:", t.Format("2006-01-02 15:04 MST"), "(the running service installs the updates then)")
	return 0
}
