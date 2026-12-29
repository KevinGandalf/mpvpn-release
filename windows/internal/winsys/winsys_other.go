//go:build !windows

package winsys

import "net/netip"

func Owner(udp bool, local netip.AddrPort) string { return "" }
func Programs() []string                          { return []string{} }
func FlushDNS()                                   {}
