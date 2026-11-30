package uplink

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestParseHexIP(t *testing.T) {
	if got := parseHexIP("01B2A8C0"); got != netip.MustParseAddr("192.168.178.1") {
		t.Fatalf("got %v", got)
	}
}

func TestResolvConfSkipsLoopback(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r")
	os.WriteFile(p, []byte("nameserver 127.0.0.1\nnameserver 192.168.178.1\nnameserver ::1\n# x\nnameserver 9.9.9.9\n"), 0o644)
	got := resolvConfServers(p)
	if len(got) != 2 || got[0] != "192.168.178.1:53" || got[1] != "9.9.9.9:53" {
		t.Fatalf("got %v", got)
	}
}

func TestDirectDNSConfigured(t *testing.T) {
	d := NewDirect([]string{"9.9.9.9", " 1.1.1.1:5353 ", ""})
	if s := d.DNSServers(); len(s) != 2 || s[0] != "9.9.9.9:53" || s[1] != "1.1.1.1:5353" {
		t.Fatalf("got %v", s)
	}
	if d.Healthy() != true || d.Name() != DirectName {
		t.Fatal("direct must always be usable")
	}
}
