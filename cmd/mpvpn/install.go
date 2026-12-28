package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/KevinGandalf/mpvpn-Full/deploy"
	"github.com/KevinGandalf/mpvpn-Full/internal/hostcfg"
)

// runInstall sets this box up with nothing but the downloaded binary:
// the embedded deploy/install.sh installs the program, the packages it
// needs and the OpenRC or systemd services (docs/anleitung/go-anwendung.md).
// PREFIX, MPVPN_RESOLVED and MPVPN_FIREWALLD are passed through.
func runInstall() int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "-install: run as root (sudo / doas)")
		return 1
	}
	if hostcfg.IsOpenWrt() {
		fmt.Fprintln(os.Stderr, "-install: on OpenWrt install the mpvpn package instead (docs/openwrt.md)")
		return 1
	}
	self, err := os.Executable()
	if err != nil {
		// No /proc (chroot, early boot): fall back to how we were called.
		self, err = exec.LookPath(os.Args[0])
		if err == nil {
			self, err = filepath.Abs(self)
		}
	}
	if err == nil {
		self, err = filepath.EvalSymlinks(self)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "-install: cannot find this program:", err)
		return 1
	}
	dir, err := os.MkdirTemp("", "mpvpn-install-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "-install:", err)
		return 1
	}
	defer os.RemoveAll(dir)
	if err := deploy.Extract(dir); err != nil {
		fmt.Fprintln(os.Stderr, "-install:", err)
		return 1
	}
	cmd := exec.Command("/bin/sh", filepath.Join(dir, "install.sh"), self)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "-install: failed:", err)
		return 1
	}
	return 0
}
