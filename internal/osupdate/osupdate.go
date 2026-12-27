// Package osupdate updates the operating system MPVPN runs on: it finds the
// distribution and its package manager, lists the waiting package updates and
// installs them on demand or in a planned maintenance window.
//
//   - Alpine (apk), Debian/Ubuntu (apt), RHEL family/Fedora (dnf), openSUSE
//     (zypper): the packages of the installed release. Never a release upgrade.
//   - MPVPN RAM-disk image: notice only, the packages belong to the image and
//     are renewed with it (internal/updater).
//   - OpenWrt, diskless Alpine, unknown systems: notice only.
//
// The package manager runs in a process of its own (mpvpn-pro -os-update-job)
// outside the service: the systemd unit is sandboxed (read-only system, no
// new privileges), and a restart of MPVPN must not kill a half-done upgrade.
// That process and the service talk through RunFile, which lives in /run and
// is gone after a reboot – and with it "reboot needed".
package osupdate

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// How updates of this system are installed.
const (
	KindPackages = "packages" // through the package manager
	KindImage    = "image"    // part of the MPVPN image
	KindManual   = "manual"   // notice only
)

// OS describes the running system.
type OS struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	Manager    string `json:"manager,omitempty"` // apk, apt, dnf, zypper, opkg
	Kind       string `json:"kind"`
	SupportEnd string `json:"support_end,omitempty"` // YYYY-MM-DD, "" = unknown
	// Built is the build day of the MPVPN image (KindImage), YYYY-MM-DD.
	Built string `json:"built,omitempty"`
	// SecurityInfo: the repositories mark security updates.
	SecurityInfo bool `json:"security_info"`
	// Note is a code for the UI: image, openwrt, diskless, ostree, unknown,
	// unattended (the distribution also updates on its own).
	Note string `json:"note,omitempty"`
}

// Supported tells whether the release still gets security updates at now
// (true when the end date is unknown).
func (o OS) Supported(now time.Time) bool {
	end, err := time.ParseInLocation("2006-01-02", o.SupportEnd, now.Location())
	return err != nil || now.Before(end.AddDate(0, 0, 1))
}

// ImageMaxAge: the image is rebuilt at least weekly. An older one is missing
// security updates – not installed, or the builds are stuck.
const ImageMaxAge = 14 * 24 * time.Hour

// Stale tells whether the running MPVPN image is too old.
func (o OS) Stale(now time.Time) bool {
	built, err := time.Parse("2006-01-02", o.Built)
	return err == nil && now.Sub(built) > ImageMaxAge
}

// supportEnd: end of (free) security support of releases whose os-release
// carries no SUPPORT_END. Sources: alpinelinux.org/releases, Debian LTS,
// Ubuntu release cycle (standard security maintenance).
var supportEnd = map[string]string{
	"alpine 3.18": "2025-05-09", "alpine 3.19": "2025-11-01", "alpine 3.20": "2026-04-01",
	"alpine 3.21": "2026-11-01", "alpine 3.22": "2027-05-01", "alpine 3.23": "2027-11-01",
	"alpine 3.24": "2028-06-01", "alpine 3.25": "2028-11-01",
	"debian 11": "2026-08-31", "debian 12": "2028-06-30", "debian 13": "2030-06-30",
	"ubuntu 20.04": "2025-05-31", "ubuntu 22.04": "2027-05-31", "ubuntu 24.04": "2029-05-31",
	"ubuntu 25.10": "2026-07-09", "ubuntu 26.04": "2031-05-29", "ubuntu 26.10": "2027-07-15",
}

// Detect inspects the system below root ("/" in production).
func Detect(root string) OS {
	return detect(root, func(name string) bool { _, err := exec.LookPath(name); return err == nil })
}

func detect(root string, have func(string) bool) OS {
	raw, err := os.ReadFile(filepath.Join(root, "etc/os-release"))
	if err != nil {
		raw, _ = os.ReadFile(filepath.Join(root, "usr/lib/os-release"))
	}
	kv := parseOSRelease(string(raw))
	o := OS{ID: kv["ID"], Name: kv["PRETTY_NAME"], Version: kv["VERSION_ID"], SupportEnd: kv["SUPPORT_END"], Kind: KindPackages}
	if o.Name == "" {
		o.Name = strings.TrimSpace(kv["NAME"] + " " + kv["VERSION_ID"])
	}
	if o.Name == "" {
		o.Name = "Linux"
	}
	if o.SupportEnd == "" {
		rel := o.Version
		if p := strings.Split(rel, "."); o.ID == "alpine" && len(p) > 2 {
			rel = p[0] + "." + p[1]
		}
		o.SupportEnd = supportEnd[o.ID+" "+rel]
	}
	for _, m := range []struct{ bin, name string }{{"apk", "apk"}, {"apt-get", "apt"}, {"dnf", "dnf"}, {"zypper", "zypper"}, {"opkg", "opkg"}} {
		if have(m.bin) {
			o.Manager = m.name
			break
		}
	}
	o.SecurityInfo = o.Manager == "apt" || o.Manager == "dnf" || o.Manager == "zypper"
	exists := func(p string) bool { _, err := os.Stat(filepath.Join(root, p)); return err == nil }
	switch {
	case exists("etc/mpvpn-ramdisk-release"):
		o.Kind, o.Note = KindImage, "image"
		b, _ := os.ReadFile(filepath.Join(root, "etc/mpvpn-ramdisk-release"))
		if t, err := time.Parse(time.RFC3339, parseOSRelease(string(b))["BUILD_TIME"]); err == nil {
			o.Built = t.Format("2006-01-02")
		}
	case o.ID == "openwrt" || o.Manager == "opkg":
		o.Kind, o.Note = KindManual, "openwrt"
	case exists("run/ostree-booted"):
		o.Kind, o.Note = KindManual, "ostree"
	case o.Manager == "":
		o.Kind, o.Note = KindManual, "unknown"
	case rootInRAM(filepath.Join(root, "proc/mounts")):
		o.Kind, o.Note = KindManual, "diskless"
	case o.Manager == "apt" && unattended(filepath.Join(root, "etc/apt/apt.conf.d/20auto-upgrades")):
		o.Note = "unattended"
	}
	return o
}

func parseOSRelease(s string) map[string]string {
	kv := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		if u, err := strconv.Unquote(v); err == nil {
			v = u
		}
		kv[k] = strings.Trim(v, `'"`)
	}
	return kv
}

// rootInRAM: / is a tmpfs (Alpine diskless mode), upgrades vanish at reboot.
func rootInRAM(mounts string) bool {
	b, _ := os.ReadFile(mounts)
	fs := ""
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 2 && f[1] == "/" {
			fs = f[2] // the last mount on / counts
		}
	}
	return fs == "tmpfs" || fs == "ramfs" || fs == "rootfs"
}

func unattended(file string) bool {
	b, _ := os.ReadFile(file)
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "APT::Periodic::Unattended-Upgrade" {
			return strings.Trim(f[1], `";`) != "0"
		}
	}
	return false
}
