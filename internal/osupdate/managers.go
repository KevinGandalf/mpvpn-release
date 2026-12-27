package osupdate

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

// Package is one waiting (or installed) update.
type Package struct {
	Name     string `json:"name"`
	Old      string `json:"old,omitempty"` // "" = new dependency
	New      string `json:"new,omitempty"`
	Security bool   `json:"security,omitempty"`
}

// runner executes a command and returns its standard output; err is an
// *exec.ExitError for a non-zero exit status.
type runner func(ctx context.Context, name string, args ...string) (string, error)

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}

// refresh downloads the package lists.
func refresh(ctx context.Context, o OS, run runner) error {
	var err error
	switch o.Manager {
	case "apk":
		// apk reuses package lists for four hours unless told otherwise
		_, err = run(ctx, "apk", "--no-interactive", "--wait", "300", "--cache-max-age", "0", "update")
	case "apt":
		// Error-Mode: a repository that cannot be reached is an error, not
		// "no updates".
		_, err = run(ctx, "apt-get", "-q", "-o", "APT::Update::Error-Mode=any", "-o", "DPkg::Lock::Timeout=300", "update")
	case "dnf":
		_, err = run(ctx, "dnf", "-q", "-y", "--refresh", "makecache")
	case "zypper":
		_, err = run(ctx, "zypper", "-n", "refresh")
	case "opkg":
		_, err = run(ctx, "opkg", "update")
	default:
		return fmt.Errorf("no supported package manager found")
	}
	if err != nil {
		return fmt.Errorf("package lists could not be loaded: %w", err)
	}
	return nil
}

// pending lists all waiting updates (after refresh), security updates marked
// where the distribution does. security only matters for zypper, which has
// them as patches instead of packages.
func pending(ctx context.Context, o OS, security bool, run runner) ([]Package, error) {
	switch o.Manager {
	case "apk":
		out, err := run(ctx, "apk", "--no-interactive", "--wait", "300", "upgrade", "--simulate")
		if err != nil {
			return nil, err
		}
		return parseApk(out), nil
	case "apt":
		out, err := run(ctx, "apt-get", "-s", "-q", "--with-new-pkgs", "upgrade")
		if err != nil {
			return nil, err
		}
		return parseApt(out), nil
	case "dnf":
		out, err := run(ctx, "dnf", "-q", "check-update")
		if c := exitCode(err); c != 0 && c != 100 { // 100 = updates available
			return nil, err
		}
		ps := parseDnf(out)
		if len(ps) == 0 {
			return nil, nil
		}
		sec, err := run(ctx, "dnf", "-q", "updateinfo", "list", "--security")
		if err != nil {
			return nil, err
		}
		markSecurity(ps, sec)
		args := []string{"-q", "--qf", "%{NAME}.%{ARCH} %{EVR}\n"}
		for _, p := range ps {
			args = append(args, p.Name)
		}
		old, _ := run(ctx, "rpm", args...) // exit 1: some are not installed yet
		have := map[string]string{}
		for _, l := range strings.Split(old, "\n") {
			if n, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
				have[n] = v
			}
		}
		for i := range ps {
			ps[i].Old = have[ps[i].Name]
		}
		return ps, nil
	case "zypper":
		if security {
			// security updates come as patches, not as single packages
			out, err := run(ctx, "zypper", "-n", "-q", "list-patches", "--category", "security")
			if err != nil && exitCode(err) < 100 {
				return nil, err
			}
			return parseZypperPatches(out), nil
		}
		if tumbleweed(o) {
			out, err := run(ctx, "zypper", "-n", "-q", "list-updates", "--all")
			return parseZypper(out), err
		}
		out, err := run(ctx, "zypper", "-n", "-q", "list-updates")
		return parseZypper(out), err
	case "opkg":
		out, err := run(ctx, "opkg", "list-upgradable")
		return parseOpkg(out), err
	}
	return nil, fmt.Errorf("no supported package manager found")
}

// install upgrades the packages ps, the wanted part of pending. It reports
// whether the package manager itself asks for a reboot.
func install(ctx context.Context, o OS, security bool, ps []Package, run runner) (reboot bool, err error) {
	switch o.Manager {
	case "apk":
		_, err = run(ctx, "apk", "--no-interactive", "--wait", "300", "upgrade")
	case "apt":
		// changed configuration files (sshd, nftables, …) stay as they are
		args := []string{"-q", "-y", "-o", "DPkg::Lock::Timeout=300", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
		// finish an upgrade that was interrupted (power loss)
		if _, err = run(ctx, "dpkg", "--force-confdef", "--force-confold", "--configure", "-a"); err != nil {
			return false, err
		}
		if !security {
			_, err = run(ctx, "apt-get", append(args, "--with-new-pkgs", "upgrade")...)
			break
		}
		args = append(args, "--only-upgrade", "install")
		n := len(args)
		for _, p := range ps {
			if p.Old != "" { // new packages come as dependencies
				args = append(args, p.Name)
			}
		}
		if len(args) > n {
			_, err = run(ctx, "apt-get", args...)
		}
	case "dnf":
		args := []string{"-y", "upgrade"}
		if security {
			args = append(args, "--security")
		}
		_, err = run(ctx, "dnf", args...)
	case "zypper":
		args := []string{"-n", "patch", "--category", "security"}
		if !security {
			args = []string{"-n", "update"}
			if tumbleweed(o) {
				args = []string{"-n", "dist-upgrade"}
			}
		}
		for i := 0; i < 3; i++ {
			_, err = run(ctx, "zypper", args...)
			c := exitCode(err)
			if c == 102 { // ZYPPER_EXIT_INF_REBOOT_NEEDED
				reboot = true
			}
			if c >= 100 && c <= 103 {
				err = nil
			}
			if c != 103 { // 103: zypper updated itself first, run it again
				break
			}
		}
	default:
		err = fmt.Errorf("no supported package manager found")
	}
	return reboot, err
}

func tumbleweed(o OS) bool { return o.ID == "opensuse-tumbleweed" }

func filter(ps []Package, security bool) []Package {
	if !security {
		return ps
	}
	var out []Package
	for _, p := range ps {
		if p.Security {
			out = append(out, p)
		}
	}
	return out
}

// (3/8) Upgrading libcrypto3 (3.5.9-r0 -> 3.5.10-r0)
var apkLine = regexp.MustCompile(`^\(\s*\d+/\d+\) (Upgrading|Installing|Downgrading|Replacing) (\S+) \((\S+)(?: -> (\S+))?\)`)

func parseApk(out string) []Package {
	var ps []Package
	for _, l := range strings.Split(out, "\n") {
		m := apkLine.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		p := Package{Name: m[2], Old: m[3], New: m[4]}
		if m[4] == "" { // Installing name (version)
			p.Old, p.New = "", m[3]
		}
		ps = append(ps, p)
	}
	return ps
}

// Inst libssl3t64 [3.0.13-0ubuntu3] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
var aptLine = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+) ([^\[]*)`)

func parseApt(out string) []Package {
	var ps []Package
	for _, l := range strings.Split(out, "\n") {
		m := aptLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		o := strings.ToLower(m[4])
		ps = append(ps, Package{Name: m[1], Old: m[2], New: m[3], Security: strings.Contains(o, "-security")})
	}
	return ps
}

// openssl-libs.x86_64    1:3.2.2-16.el10_0.4    baseos
func parseDnf(out string) []Package {
	var ps []Package
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "Obsoleting") {
			break
		}
		f := strings.Fields(l)
		if len(f) != 3 || !strings.Contains(f[0], ".") || !strings.ContainsAny(f[1], "-") {
			continue
		}
		ps = append(ps, Package{Name: f[0], New: f[1]})
	}
	return ps
}

var nevra = regexp.MustCompile(`^(.+)-([^-]+-[^-]+)\.(x86_64|aarch64|noarch|i686|armv7hl|ppc64le|s390x)$`)

// markSecurity flags packages named in "dnf updateinfo list --security".
func markSecurity(ps []Package, out string) {
	sec := map[string]bool{}
	for _, f := range strings.Fields(out) {
		if m := nevra.FindStringSubmatch(f); m != nil {
			sec[m[1]+"."+m[3]] = true
		}
	}
	for i := range ps {
		ps[i].Security = sec[ps[i].Name]
	}
}

// table splits a zypper table row; nil for headers, rules and other lines.
func table(l string, n int) []string {
	f := strings.Split(l, "|")
	if len(f) < n {
		return nil
	}
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	return f
}

// v | Main Update Repository | openssl-3 | 3.1.4-1 | 3.1.4-2 | x86_64
func parseZypper(out string) []Package {
	var ps []Package
	for _, l := range strings.Split(out, "\n") {
		if f := table(l, 6); f != nil && f[0] == "v" {
			ps = append(ps, Package{Name: f[2], Old: f[3], New: f[4]})
		}
	}
	return ps
}

// Repository | Name | Category | Severity | Interactive | Status | … | Summary
func parseZypperPatches(out string) []Package {
	var ps []Package
	for _, l := range strings.Split(out, "\n") {
		if f := table(l, 6); f != nil && f[2] == "security" {
			ps = append(ps, Package{Name: f[1], New: f[3], Security: true})
		}
	}
	return ps
}

// dnsmasq - 2.90-r3 - 2.90-r4
func parseOpkg(out string) []Package {
	var ps []Package
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Split(strings.TrimSpace(l), " - "); len(f) == 3 {
			ps = append(ps, Package{Name: f[0], Old: f[1], New: f[2]})
		}
	}
	return ps
}
