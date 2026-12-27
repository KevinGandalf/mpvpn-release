package osupdate

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Reason says why a reboot is needed.
type Reason struct {
	Code   string `json:"code"` // system, kernel, modules, libs
	Detail string `json:"detail,omitempty"`
}

var kernelPkg = regexp.MustCompile(`^(linux-(lts|virt|stable|edge|rpi|image|generic)|kernel(-core|-default|-rt)?(\.|$))`)

// rebootReasons: what still runs in its old version. A reboot is needed when
//   - the distribution says so (/run/reboot-required),
//   - a new kernel was installed, or the modules of the running one are gone
//     (Alpine replaces them: tun, WireGuard or nftables could no longer load),
//   - processes still use libraries that were replaced (openssl, libc, …): the
//     old, vulnerable code stays in memory until they restart.
func rebootReasons(root, kernel string, installed []Package) []Reason {
	var rs []Reason
	if _, err := os.Stat(filepath.Join(root, "run/reboot-required")); err == nil {
		rs = append(rs, Reason{Code: "system"})
	}
	newKernel := ""
	for _, p := range installed {
		if kernelPkg.MatchString(p.Name) {
			newKernel = p.New
		}
	}
	modules, _ := os.ReadDir(filepath.Join(root, "lib/modules"))
	running, boot := false, bootTime(filepath.Join(root, "proc/stat"))
	for _, d := range modules {
		if d.Name() == kernel {
			running = true
		} else if i, err := d.Info(); err == nil && !boot.IsZero() && i.ModTime().After(boot) {
			newKernel = d.Name()
		}
	}
	switch {
	case len(modules) > 0 && !running:
		rs = append(rs, Reason{"modules", kernel})
	case newKernel != "":
		rs = append(rs, Reason{"kernel", newKernel})
	}
	if ps := staleProcesses(filepath.Join(root, "proc")); len(ps) > 0 {
		if len(ps) > 8 {
			ps = append(ps[:8], "…")
		}
		rs = append(rs, Reason{"libs", strings.Join(ps, ", ")})
	}
	return rs
}

func bootTime(stat string) time.Time {
	b, _ := os.ReadFile(stat)
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "btime "); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

// staleProcesses names processes that still map a deleted system library.
func staleProcesses(proc string) []string {
	var names []string
	maps, _ := filepath.Glob(filepath.Join(proc, "[0-9]*", "maps"))
	for _, m := range maps {
		b, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasSuffix(l, " (deleted)") || !strings.Contains(l, ".so") {
				continue
			}
			i := strings.IndexByte(l, '/')
			if i < 0 || !(strings.HasPrefix(l[i:], "/lib") || strings.HasPrefix(l[i:], "/usr/lib")) {
				continue
			}
			c, _ := os.ReadFile(filepath.Join(filepath.Dir(m), "comm"))
			if n := strings.TrimSpace(string(c)); n != "" && !slices.Contains(names, n) {
				names = append(names, n)
			}
			break
		}
	}
	slices.Sort(names)
	return names
}
