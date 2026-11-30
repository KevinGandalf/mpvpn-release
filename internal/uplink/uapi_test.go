package uplink

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
)

func TestKeyToHexAcceptsBase64AndHex(t *testing.T) {
	raw := make([]byte, 32)
	raw[0], raw[31] = 1, 2
	b64 := base64.StdEncoding.EncodeToString(raw)
	hx, err := keyToHex(b64)
	if err != nil {
		t.Fatal(err)
	}
	if hx != hex.EncodeToString(raw) {
		t.Fatal(hx)
	}
	again, err := keyToHex(hx)
	if err != nil || again != hx {
		t.Fatal(again, err)
	}
}

func TestNormalizeUAPILiteralNewlines(t *testing.T) {
	raw := make([]byte, 32)
	raw[31] = 7
	b64 := base64.StdEncoding.EncodeToString(raw)
	in := "private_key=" + b64 + `\npublic_key=` + b64 + `\nendpoint=127.0.0.1:51820\nallowed_ip=0.0.0.0/0`
	out, err := NormalizeUAPI(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "private_key="+hex.EncodeToString(raw)) {
		t.Fatal(out)
	}
	if !strings.Contains(out, "endpoint=127.0.0.1:51820") {
		t.Fatal(out)
	}
	if !strings.HasPrefix(out, "fwmark=") {
		t.Fatal(out)
	}
}

func TestNormalizeRejectsPlaceholder(t *testing.T) {
	_, err := NormalizeUAPI("private_key=YOUR_PRIVATE_KEY_HERE\npublic_key=abc\n")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestEndpointsAreIPv4Only(t *testing.T) {
	if _, err := resolveEndpoint("[2001:db8::1]:51820"); err == nil {
		t.Fatal("IPv6 endpoint accepted although IPv6 is disabled")
	}
	if got, err := resolveEndpoint("192.0.2.7:51820"); err != nil || got != "192.0.2.7:51820" {
		t.Fatalf("IPv4 endpoint: %q %v", got, err)
	}
	old := lookupIPv4
	defer func() { lookupIPv4 = old }()
	lookupIPv4 = func(string) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil }
	if got, err := resolveEndpoint("vpn.example:51820"); err != nil || got != "198.51.100.9:51820" {
		t.Fatalf("hostname endpoint: %q %v", got, err)
	}
}
