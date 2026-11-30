//go:build !linux

package uplink

import (
	"net"
	"syscall"
)

// endpointResolver: fwmark routing exists on Linux only.
var endpointResolver = net.DefaultResolver

func markSocket(_, _ string, _ syscall.RawConn) error { return nil }
