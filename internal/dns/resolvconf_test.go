package dns

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolverCheck(t *testing.T) {
	p := filepath.Join(t.TempDir(), "resolv.conf")
	write := func(s string) { _ = os.WriteFile(p, []byte(s), 0o644) }

	write("# dhcp\nnameserver 192.168.1.1\n")
	if ns, ok := ResolverCheck(p, "127.0.0.1:53"); ok || len(ns) != 1 {
		t.Fatalf("router resolver must be reported as bypassing: %v %v", ns, ok)
	}
	write("nameserver 127.0.0.1\nnameserver 192.168.1.1\n")
	if _, ok := ResolverCheck(p, "127.0.0.1:53"); !ok {
		t.Fatal("127.0.0.1 should match dns.local 127.0.0.1:53")
	}
	if _, ok := ResolverCheck(p, "127.0.0.1:5353"); ok {
		t.Fatal("resolv.conf cannot reach a listener on port 5353")
	}
	if _, ok := ResolverCheck(p, "0.0.0.0:53"); !ok {
		t.Fatal("wildcard listener answers on loopback")
	}
}
