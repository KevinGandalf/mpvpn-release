package osupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, root, name, data string) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDetect(t *testing.T) {
	alpine := "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.21.8\nPRETTY_NAME=\"Alpine Linux v3.21\"\n"
	for _, c := range []struct {
		name, release, bin string
		files              map[string]string
		manager, kind      string
		note, end          string
	}{
		{"alpine", alpine, "apk", map[string]string{"proc/mounts": "/dev/vda3 / ext4 rw 0 0\n"}, "apk", KindPackages, "", "2026-11-01"},
		{"alpine diskless", alpine, "apk", map[string]string{"proc/mounts": "rootfs / rootfs rw 0 0\ntmpfs / tmpfs rw 0 0\n"}, "apk", KindManual, "diskless", "2026-11-01"},
		{"mpvpn image", alpine, "apk", map[string]string{"etc/mpvpn-ramdisk-release": "x", "proc/mounts": "rootfs / rootfs rw 0 0\n"}, "apk", KindImage, "image", "2026-11-01"},
		{"debian", "ID=debian\nVERSION_ID=\"13\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n", "apt-get", nil, "apt", KindPackages, "", "2030-06-30"},
		{"ubuntu", "ID=ubuntu\nVERSION_ID=\"24.04\"\n", "apt-get", map[string]string{"etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"}, "apt", KindPackages, "unattended", "2029-05-31"},
		{"alma", "ID=\"almalinux\"\nVERSION_ID=\"10.3\"\nSUPPORT_END=2035-06-01\n", "dnf", nil, "dnf", KindPackages, "", "2035-06-01"},
		{"openwrt with apk", "ID=\"openwrt\"\nVERSION_ID=\"25.12\"\n", "apk", nil, "apk", KindManual, "openwrt", ""},
		{"unknown", "ID=void\n", "xbps", nil, "", KindManual, "unknown", ""},
	} {
		root := t.TempDir()
		write(t, root, "etc/os-release", c.release)
		for n, d := range c.files {
			write(t, root, n, d)
		}
		o := detect(root, func(b string) bool { return b == c.bin })
		if o.Manager != c.manager || o.Kind != c.kind || o.Note != c.note || o.SupportEnd != c.end {
			t.Errorf("%s: %+v", c.name, o)
		}
	}
	o := OS{SupportEnd: "2026-11-01"}
	if !o.Supported(time.Date(2026, 11, 1, 23, 0, 0, 0, time.UTC)) || o.Supported(time.Date(2026, 11, 2, 0, 0, 1, 0, time.UTC)) || !(OS{}).Supported(time.Now()) {
		t.Error("support end")
	}
}

func TestSchedule(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Skip(err)
	}
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, berlin)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct{ days, time, now, want string }{
		{"daily", "03:30", "2026-12-27 03:29", "2026-12-27 03:30"},
		{"daily", "03:30", "2026-12-27 03:30", "2026-12-28 03:30"},
		{"sun", "04:00", "2026-12-27 22:41", "2027-01-03 04:00"},
		{"Mon, thu", "04:00", "2026-12-28 05:00", "2026-12-31 04:00"},
		{"1,15", "02:00", "2026-12-15 02:00", "2027-01-01 02:00"},
		{"28", "02:00", "2027-01-28 03:00", "2027-02-28 02:00"},
		// daylight saving: 02:30 does not exist on 2027-03-28
		{"daily", "04:00", "2027-03-27 12:00", "2027-03-28 04:00"},
	} {
		s, err := ParseSchedule(c.days, c.time)
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		if got := s.Next(at(c.now)); !got.Equal(at(c.want)) {
			t.Errorf("%+v: got %v", c, got)
		}
	}
	s, _ := ParseSchedule("daily", "02:30")
	if n := s.Next(at("2027-03-27 12:00")); n.IsZero() || n.Day() != 28 {
		t.Errorf("skipped hour: %v", n)
	}
	for _, bad := range [][2]string{{"", "04:00"}, {"31", "04:00"}, {"0", "04:00"}, {"mon,3", "04:00"}, {"someday", "04:00"}, {"daily", "25:00"}, {"daily", ""}} {
		if _, err := ParseSchedule(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	now := at("2026-12-27 22:00")
	if p, err := ParsePlan("2026-12-30T03:00", now); err != nil || !p.Equal(at("2026-12-30 03:00")) {
		t.Errorf("plan %v %v", p, err)
	}
	for _, bad := range []string{"2026-12-27 21:59", "tomorrow", "2028-12-30 03:00"} {
		if _, err := ParsePlan(bad, now); err == nil {
			t.Errorf("plan accepted %q", bad)
		}
	}
}

func TestParsers(t *testing.T) {
	apk := parseApk("WARNING: This simulation is not reliable as apk-tools upgrade is available.\n(1/3) Upgrading libcrypto3 (3.5.9-r0 -> 3.5.10-r0)\n( 2/12) Installing linux-lts (6.12.1-r0)\n(3/3) Purging old (1-r0)\nOK: 7 MiB in 16 packages\n")
	if !reflect.DeepEqual(apk, []Package{{Name: "libcrypto3", Old: "3.5.9-r0", New: "3.5.10-r0"}, {Name: "linux-lts", New: "6.12.1-r0"}}) {
		t.Errorf("apk %+v", apk)
	}
	apt := parseApt("Inst libssl3t64 [3.0.13-0ubuntu3] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])\nInst tzdata [2025a] (2026b Debian:13.8/stable [all])\nInst linux-image-6.12.9-amd64 (6.12.9-1 Debian-Security:13/stable-security [amd64])\nConf tzdata (2026b Debian:13.8/stable [all])\n")
	if !reflect.DeepEqual(apt, []Package{{"libssl3t64", "3.0.13-0ubuntu3", "3.0.13-0ubuntu3.4", true}, {"tzdata", "2025a", "2026b", false}, {"linux-image-6.12.9-amd64", "", "6.12.9-1", true}}) {
		t.Errorf("apt %+v", apt)
	}
	dnf := parseDnf("\nopenssl-libs.x86_64    1:3.2.2-16.el10_0.4    baseos\ntzdata.noarch   2026b-1.el10   baseos\nObsoleting Packages\nfoo.x86_64  1-1  baseos\n")
	markSecurity(dnf, "ALSA-2026:1 Important/Sec. openssl-libs-1:3.2.2-16.el10_0.4.x86_64\n")
	if !reflect.DeepEqual(dnf, []Package{{"openssl-libs.x86_64", "", "1:3.2.2-16.el10_0.4", true}, {"tzdata.noarch", "", "2026b-1.el10", false}}) {
		t.Errorf("dnf %+v", dnf)
	}
	zy := parseZypper("S  | Repository | Name | Current Version | Available Version | Arch\n---+---\nv  | Main | openssl-3 | 3.1.4-1 | 3.1.4-2 | x86_64\n")
	if !reflect.DeepEqual(zy, []Package{{Name: "openssl-3", Old: "3.1.4-1", New: "3.1.4-2"}}) {
		t.Errorf("zypper %+v", zy)
	}
	if o := parseOpkg("dnsmasq - 2.90-r3 - 2.90-r4\n"); len(o) != 1 || o[0].New != "2.90-r4" {
		t.Errorf("opkg %+v", o)
	}
}

func TestRebootReasons(t *testing.T) {
	root := t.TempDir()
	write(t, root, "proc/stat", fmt.Sprintf("cpu 1\nbtime %d\n", time.Now().Add(-time.Hour).Unix()))
	if rs := rebootReasons(root, "6.12.1", nil); len(rs) != 0 {
		t.Fatalf("clean system: %v", rs)
	}
	// Alpine: the modules of the running kernel were replaced
	write(t, root, "lib/modules/6.12.2/x", "")
	if rs := rebootReasons(root, "6.12.1", nil); len(rs) != 1 || rs[0].Code != "modules" {
		t.Fatalf("modules: %v", rs)
	}
	// Debian: a second kernel appeared after boot
	write(t, root, "lib/modules/6.12.1/x", "")
	if rs := rebootReasons(root, "6.12.1", nil); len(rs) != 1 || rs[0] != (Reason{"kernel", "6.12.2"}) {
		t.Fatalf("kernel: %v", rs)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(root, "lib/modules/6.12.2"), old, old); err != nil {
		t.Fatal(err)
	}
	write(t, root, "proc/12/maps", "7f0 r-xp 0 00:1 5 /usr/lib/libcrypto.so.3 (deleted)\n")
	write(t, root, "proc/12/comm", "sshd\n")
	write(t, root, "proc/13/maps", "7f0 r-xp 0 00:1 5 /tmp/x.so (deleted)\n")
	write(t, root, "proc/13/comm", "other\n")
	write(t, root, "run/reboot-required", "")
	rs := rebootReasons(root, "6.12.1", nil)
	if !reflect.DeepEqual(rs, []Reason{{Code: "system"}, {"libs", "sshd"}}) {
		t.Fatalf("libs: %v", rs)
	}
	if rs := rebootReasons(t.TempDir(), "6", []Package{{Name: "linux-virt", New: "2"}}); len(rs) != 1 || rs[0].Code != "kernel" {
		t.Fatalf("kernel package: %v", rs)
	}
}

func exitErr(code int) error {
	return exec.Command("sh", "-c", fmt.Sprintf("exit %d", code)).Run()
}

// fakeWorker: an apt system whose commands are answered by f.
func fakeWorker(t *testing.T, manager string, f runner) (*Worker, *[]string) {
	var cmds []string
	w := &Worker{OS: OS{Manager: manager, Kind: KindPackages, SecurityInfo: manager != "apk"}, Root: t.TempDir(), RunFile: filepath.Join(t.TempDir(), "run.json"),
		free: func(string) int64 { return 5000 }}
	w.run = func(ctx context.Context, name string, args ...string) (string, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		return f(ctx, name, args...)
	}
	w.reboot = func(context.Context) error { cmds = append(cmds, "REBOOT"); return nil }
	return w, &cmds
}

func TestWorkerSecurityOnly(t *testing.T) {
	installed := false
	w, cmds := fakeWorker(t, "apt", func(_ context.Context, name string, args ...string) (string, error) {
		a := strings.Join(args, " ")
		switch {
		case strings.HasSuffix(a, "--only-upgrade install openssl"):
			installed = true
		case strings.Contains(a, "-s ") && installed:
			return "Inst vim [1] (2 Debian:13/stable [all])\n", nil
		case strings.Contains(a, "-s "):
			return "Inst openssl [1] (2 Debian-Security:13/stable-security [all])\nInst vim [1] (2 Debian:13/stable [all])\n", nil
		}
		return "", nil
	})
	if err := w.Run(t.Context(), Job{Kind: JobInstall, Security: true, Reboot: true}); err != nil {
		t.Fatal(err)
	}
	r := readResult(w.RunFile)
	if len(r.Installed) != 1 || r.Installed[0].Name != "openssl" || len(r.Packages) != 1 || r.Busy != "" || r.PID != 0 {
		t.Fatalf("%+v\n%v", r, *cmds)
	}
	if strings.Contains(strings.Join(*cmds, "\n"), "REBOOT") {
		t.Fatal("rebooted although nothing needs it")
	}
}

func TestWorkerRebootAndErrors(t *testing.T) {
	fail := false
	w, cmds := fakeWorker(t, "apk", func(_ context.Context, _ string, args ...string) (string, error) {
		a := strings.Join(args, " ")
		if strings.Contains(a, "--simulate") {
			return "(1/1) Upgrading linux-lts (1 -> 2)\n", nil
		}
		if fail && strings.HasSuffix(a, "upgrade") {
			return "", errors.New("boom")
		}
		return "", nil
	})
	// a planned run with reboot, but the upgrade fails: never reboot
	fail = true
	if err := w.Run(t.Context(), Job{Kind: JobInstall, Reboot: true}); err == nil || strings.Contains(strings.Join(*cmds, "\n"), "REBOOT") {
		t.Fatalf("err %v, %v", err, *cmds)
	}
	if r := readResult(w.RunFile); r.Error == "" || r.Busy != "" {
		t.Fatalf("%+v", r)
	}
	// no space: nothing is touched
	*cmds, w.free = nil, func(string) int64 { return 10 }
	if err := w.Run(t.Context(), Job{Kind: JobInstall}); err == nil || !strings.Contains(err.Error(), "free space") || strings.Contains((*cmds)[len(*cmds)-1], "upgrade ") && !strings.Contains((*cmds)[len(*cmds)-1], "--simulate") {
		t.Fatalf("err %v, %v", err, *cmds)
	}
	w.free = func(string) int64 { return -1 }
	// the network comes back at the third try
	tries := 0
	w2, cmds2 := fakeWorker(t, "apk", func(_ context.Context, _ string, args ...string) (string, error) {
		a := strings.Join(args, " ")
		if strings.HasSuffix(a, " update") {
			if tries++; tries < 3 {
				return "", errors.New("network")
			}
		}
		if strings.Contains(a, "--simulate") && tries == 3 {
			tries++
			return "(1/1) Upgrading linux-lts (1 -> 2)\n", nil
		}
		return "", nil
	})
	if err := w2.Run(t.Context(), Job{Kind: JobInstall, Reboot: true, Retry: true}); err != nil {
		t.Fatal(err)
	}
	if c := *cmds2; c[len(c)-1] != "REBOOT" {
		t.Fatalf("no reboot after a new kernel: %v", c)
	}
	if r := readResult(w2.RunFile); r.Busy != "rebooting" || r.Finished.IsZero() {
		t.Fatalf("%+v", r)
	}
}

func TestZypperExitCodes(t *testing.T) {
	n := 0
	reboot, err := install(t.Context(), OS{Manager: "zypper"}, true, nil, func(context.Context, string, ...string) (string, error) {
		n++
		return "", exitErr(map[int]int{1: 103, 2: 102}[n])
	})
	if err != nil || !reboot || n != 2 {
		t.Fatalf("reboot %v err %v runs %d", reboot, err, n)
	}
	if _, err := install(t.Context(), OS{Manager: "zypper"}, false, nil, func(context.Context, string, ...string) (string, error) { return "", exitErr(4) }); err == nil {
		t.Fatal("error swallowed")
	}
}

func TestJobString(t *testing.T) {
	for _, j := range []Job{{Kind: JobCheck}, {Kind: JobInstall, Security: true, Reboot: true, Retry: true}} {
		if got, err := ParseJob(j.String()); err != nil || got != j {
			t.Errorf("%v: %v %v", j, got, err)
		}
	}
	if _, err := ParseJob("install,rm"); err == nil {
		t.Error("unknown option accepted")
	}
}

type clock struct{ t time.Time }

func testManager(t *testing.T, cfg Config, start time.Time) (*Manager, *clock, *[]Job) {
	c := &clock{start}
	var jobs []Job
	dir := t.TempDir()
	m := &Manager{os: OS{Manager: "apk", Kind: KindPackages}, runFile: filepath.Join(dir, "run.json"), dir: dir, now: func() time.Time { return c.t },
		HintFile: filepath.Join(dir, "hint")}
	m.spawn = func(j Job) error {
		jobs = append(jobs, j)
		return writeFile(m.runFile, Result{Job: j.Kind, Started: c.t, Finished: c.t, CheckedAt: c.t, Installed: []Package{{Name: "a"}}, Packages: []Package{{Name: "b", Security: true}}})
	}
	m.Configure(cfg)
	return m, c, &jobs
}

func TestManagerWindow(t *testing.T) {
	s, _ := ParseSchedule("daily", "03:00")
	start := time.Date(2026, 12, 27, 22, 0, 0, 0, time.UTC)
	m, c, jobs := testManager(t, Config{Mode: ModeAuto, Schedule: s, Reboot: true}, start)
	hold, block := "busy", ""
	m.Hold = func() string { return hold }
	m.RebootBlock = func() string { return block }
	var audit []string
	m.Audit = func(s string) { audit = append(audit, s) }
	step := func(at time.Time) { c.t = at; m.tick(at, false) }
	due := time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC)
	step(due.Add(-time.Second))
	if len(*jobs) != 0 || !m.State().Next.Equal(due) {
		t.Fatalf("too early: %v", *jobs)
	}
	step(due) // MPVPN is updating itself: wait
	if len(*jobs) != 0 {
		t.Fatal("ran while on hold")
	}
	hold = ""
	step(due.Add(5 * time.Minute))
	if len(*jobs) != 1 || (*jobs)[0] != (Job{Kind: JobInstall, Reboot: true, Retry: true}) {
		t.Fatalf("jobs %v", *jobs)
	}
	step(due.Add(6 * time.Minute))
	if len(*jobs) != 1 || !m.State().Next.Equal(due.AddDate(0, 0, 1)) {
		t.Fatalf("ran twice: %v, next %v", *jobs, m.State().Next)
	}
	if st := m.State(); st.Last == nil || st.Last.Count != 1 || len(audit) != 2 {
		t.Fatalf("last %+v audit %v", st.Last, audit)
	}
	if b, _ := os.ReadFile(m.HintFile); !strings.Contains(string(b), "1 operating system updates waiting (1 security)") {
		t.Fatalf("hint %q", b)
	}
	// next night the box is suspended until 08:00: skipped, with a notice
	step(due.AddDate(0, 0, 1).Add(5 * time.Hour))
	if len(*jobs) != 1 || m.State().Notice == "" {
		t.Fatalf("late run: %v", *jobs)
	}
	// the vault would stay locked: install, but do not reboot
	block = "vault"
	step(due.AddDate(0, 0, 2))
	if len(*jobs) != 2 || (*jobs)[1].Reboot {
		t.Fatalf("jobs %v", *jobs)
	}
	// clock set back by NTP: the plan follows
	step(start.AddDate(0, 0, -20))
	if !m.State().Next.Equal(due.AddDate(0, 0, -20)) {
		t.Fatalf("next %v", m.State().Next)
	}
	m.Configure(Config{Mode: ModeOff})
	if !m.State().Next.IsZero() {
		t.Fatal("off still has a next run")
	}
}

func TestManagerPlanAndCheck(t *testing.T) {
	start := time.Date(2026, 12, 27, 22, 0, 0, 0, time.UTC)
	m, c, jobs := testManager(t, Config{Mode: ModeOff}, start)
	step := func(at time.Time) { c.t = at; m.tick(at, true) }
	if m.Plan("2026-12-27T21:00") == nil {
		t.Fatal("past accepted")
	}
	if err := m.Plan("2026-12-28T03:00"); err != nil {
		t.Fatal(err)
	}
	step(start.Add(time.Hour))
	if len(*jobs) != 0 {
		t.Fatal("mode off must not check")
	}
	step(start.Add(5 * time.Hour)) // works with mode off as well
	step(start.Add(6 * time.Hour))
	if len(*jobs) != 1 || (*jobs)[0].Kind != JobInstall || !m.State().Planned.IsZero() {
		t.Fatalf("jobs %v planned %v", *jobs, m.State().Planned)
	}
	m.Configure(Config{Mode: ModeNotify})
	step(start.Add(28 * time.Hour))
	if len(*jobs) != 1 {
		t.Fatal("checked again within a day")
	}
	step(start.Add(30 * time.Hour))
	step(start.Add(31 * time.Hour))
	if len(*jobs) != 2 || (*jobs)[1].Kind != JobCheck {
		t.Fatalf("jobs %v", *jobs)
	}
	// a job that died does not block for ever
	_ = writeFile(m.runFile, Result{Job: JobInstall, PID: 1 << 30, Busy: "installing", Started: c.t})
	if st := m.State(); st.Result.Busy != "" || st.Result.Error == "" {
		t.Fatalf("%+v", st.Result)
	}
	// a running one does
	_ = writeFile(m.runFile, Result{Job: JobInstall, PID: os.Getpid(), Busy: "installing", Started: c.t})
	if err := m.Start(Job{Kind: JobInstall}); err != errRunning {
		t.Fatalf("second job: %v", err)
	}
	m.os.Kind = KindManual
	if m.Plan("2026-12-29T03:00") == nil {
		t.Fatal("plan on a system without installs")
	}
}

// The RAM-disk's system is part of the image: no checks, no plan, no window.
func TestManagerRAMDisk(t *testing.T) {
	s, _ := ParseSchedule("daily", "03:00")
	start := time.Date(2026, 12, 27, 22, 0, 0, 0, time.UTC)
	m, c, jobs := testManager(t, Config{Mode: ModeAuto, Schedule: s, Reboot: true}, start)
	m.os.Kind = KindImage
	if m.Plan("2026-12-28T03:00") == nil || m.Start(Job{Kind: JobInstall}) == nil || m.Start(Job{Kind: JobReboot}) == nil {
		t.Fatal("job accepted")
	}
	_ = WritePlan(m.dir, start.Add(time.Hour))
	for i := range 30 {
		c.t = start.Add(time.Duration(i) * time.Hour)
		m.tick(c.t, true)
	}
	if len(*jobs) != 0 || !m.State().Next.IsZero() {
		t.Fatalf("jobs %v", *jobs)
	}
}

func TestImageAge(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/os-release", "ID=alpine\nVERSION_ID=3.25.1\n")
	write(t, root, "etc/mpvpn-ramdisk-release", "IMAGE_VERSION=2026.12.07.1\nBUILD_TIME=2026-12-07T04:41:00Z\n")
	o := detect(root, func(b string) bool { return b == "apk" })
	if o.Kind != KindImage || o.Built != "2026-12-07" {
		t.Fatalf("%+v", o)
	}
	m, c, _ := testManager(t, Config{Mode: ModeNotify}, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	m.os, m.HintFile = o, filepath.Join(t.TempDir(), "hint")
	m.tick(c.t, true)
	if _, err := os.Stat(m.HintFile); err == nil || m.State().Stale {
		t.Error("stale after 13 days")
	}
	c.t = c.t.AddDate(0, 0, 2)
	m.tick(c.t, true)
	if b, _ := os.ReadFile(m.HintFile); !strings.Contains(string(b), "2026-12-07") || !m.State().Stale {
		t.Errorf("not stale after 15 days: %q", b)
	}
	if (OS{}).Stale(c.t) {
		t.Error("installed system is never a stale image")
	}
}

func TestLockIsExclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l")
	f, err := lock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock(p); err != errRunning {
		t.Fatalf("second lock: %v", err)
	}
	f.Close()
	if f, err = lock(p); err != nil {
		t.Fatal(err)
	}
	f.Close()
}
