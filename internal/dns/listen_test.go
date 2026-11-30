package dns

import (
	"net"
	"testing"
)

// A wildcard listener whose port is already held on one address (as
// systemd-resolved holds 127.0.0.53:53) falls back to per-address listeners.
func TestListenDNSFallsBackPerAddress(t *testing.T) {
	busy, err := net.ListenPacket("udp4", "127.0.0.53:0")
	if err != nil {
		t.Skip("127.0.0.53 not available:", err)
	}
	defer busy.Close()
	_, port, _ := net.SplitHostPort(busy.LocalAddr().String())
	pcs, addrs, err := listenDNS("0.0.0.0:" + port)
	if err != nil {
		t.Fatalf("fallback: %v", err)
	}
	defer func() {
		for _, pc := range pcs {
			pc.Close()
		}
	}()
	found := false
	for _, a := range addrs {
		found = found || a == "127.0.0.1:"+port
	}
	if !found {
		t.Fatalf("127.0.0.1 not served: %v", addrs)
	}
}
