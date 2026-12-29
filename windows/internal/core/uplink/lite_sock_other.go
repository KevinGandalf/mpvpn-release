//go:build !windows

package uplink

import "syscall"

func markSocket(_, _ string, _ syscall.RawConn) error { return nil }
