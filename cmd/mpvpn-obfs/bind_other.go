//go:build !darwin && !linux

package main

import (
	"net"

	"github.com/KevinGandalf/mpvpn-Full/internal/obfuscation"
)

func relayDialer(string, int) (obfuscation.DialFunc, string, error) {
	d := &net.Dialer{}
	return d.DialContext, "unbound", nil
}
