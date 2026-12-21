//go:build linux

package fremd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// The client is not started directly: MPVPN starts itself again (wrapper) in
// the client's network namespace with a new mount namespace. The wrapper
// sets up the mounts the client needs and then replaces itself with the
// client (exec). Its instructions come in the environment.
const wrapEnv = "MPVPN_FREMD_WRAP"

type wrapSpec struct {
	Binds []Bind   `json:"binds"`
	Argv  []string `json:"argv"`
}

// MaybeWrap must run first in main: in the wrapper it never returns.
func MaybeWrap() {
	spec := os.Getenv(wrapEnv)
	if spec == "" {
		return
	}
	if err := wrap(spec); err != nil {
		fmt.Fprintln(os.Stderr, "mpvpn client wrapper:", err)
		os.Exit(127)
	}
}

func wrap(spec string) error {
	var s wrapSpec
	if err := json.Unmarshal([]byte(spec), &s); err != nil {
		return err
	}
	if len(s.Argv) == 0 {
		return fmt.Errorf("no command")
	}
	// mounts below stay in this namespace
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_SLAVE, ""); err != nil {
		return fmt.Errorf("make / slave: %w", err)
	}
	// open every source before the first mount: a source below /run
	// (RunDir) is hidden once the client's own /run is mounted
	srcs := make([]string, len(s.Binds))
	for i, b := range s.Binds {
		fd, err := unix.Open(b.Src, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("bind %s: %w", b.Src, err)
		}
		defer unix.Close(fd)
		srcs[i] = fmt.Sprintf("/proc/self/fd/%d", fd)
	}
	for i, b := range s.Binds {
		if err := bindMount(srcs[i], b.Dst); err != nil {
			return fmt.Errorf("%w (source %s)", err, b.Src)
		}
	}
	env := make([]string, 0, len(os.Environ()))
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, wrapEnv+"=") {
			env = append(env, e)
		}
	}
	return syscall.Exec(s.Argv[0], s.Argv, env)
}

func bindMount(src, dst string) error {
	st, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("bind %s: %w", src, err)
	}
	if st.IsDir() {
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return fmt.Errorf("bind %s: %w", dst, err)
		}
	} else {
		// a file behind a symlink (resolv.conf → /run/systemd/resolve/…):
		// mount on the target, creating it where it is missing (in the
		// client's own /run, which is mounted before)
		dst = resolveLink(dst)
		if _, err := os.Stat(dst); err != nil {
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return fmt.Errorf("bind %s: %w", dst, err)
			}
			f, err := os.OpenFile(dst, os.O_CREATE|os.O_RDONLY, 0o644)
			if err != nil {
				return fmt.Errorf("bind %s: %w", dst, err)
			}
			f.Close()
		}
	}
	if err := unix.Mount(src, dst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("bind %s on %s: %w", src, dst, err)
	}
	return nil
}

// resolveLink follows symlinks of p (at most 8), also to targets that do
// not exist.
func resolveLink(p string) string {
	for n := 0; n < 8; n++ {
		t, err := os.Readlink(p)
		if err != nil {
			return p
		}
		if !filepath.IsAbs(t) {
			t = filepath.Join(filepath.Dir(p), t)
		}
		p = filepath.Clean(t)
	}
	return p
}

// wrapCommand returns the environment entry that makes MPVPN's own binary
// run argv with the binds.
func wrapCommand(binds []Bind, argv []string) (string, error) {
	b, err := json.Marshal(wrapSpec{Binds: binds, Argv: argv})
	if err != nil {
		return "", err
	}
	return wrapEnv + "=" + string(b), nil
}
