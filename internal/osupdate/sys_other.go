//go:build !linux

package osupdate

import (
	"os"
	"syscall"
)

func kernelRelease() string              { return "" }
func freeMB(string) int64                { return -1 }
func lock(path string) (*os.File, error) { return os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) }
func detached() *syscall.SysProcAttr     { return nil }
func syncDisks()                         {}
