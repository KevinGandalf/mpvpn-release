package uplink

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/netip"
	"testing"

	"golang.org/x/crypto/curve25519"
)

// ListenPort must report the real bind port even where wireguard-go reports 0
// (kernels without IPv6); obfuscation relies on it.
func TestListenPortKnownWithoutExplicitPort(t *testing.T) {
	var priv, peer [32]byte
	_, _ = rand.Read(priv[:])
	_, _ = rand.Read(peer[:])
	pub, _ := curve25519.X25519(peer[:], curve25519.Basepoint)
	conf := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:9\nallowed_ip=0.0.0.0/0",
		base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub))
	u, err := NewWGUplink("x", conf, netip.MustParseAddr("10.9.0.2"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if u.ListenPort() == 0 {
		t.Fatal("listen port unknown")
	}
	if got := uapiListenPort("private_key=ab\nlisten_port=51820\nfwmark=1"); got != 51820 {
		t.Fatalf("uapiListenPort = %d", got)
	}
}

// A fresh uplink must not take traffic before a probe has succeeded.
func TestNewUplinkStartsUnhealthy(t *testing.T) {
	var priv, peer [32]byte
	_, _ = rand.Read(priv[:])
	_, _ = rand.Read(peer[:])
	pub, _ := curve25519.X25519(peer[:], curve25519.Basepoint)
	conf := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=127.0.0.1:9\nallowed_ip=0.0.0.0/0",
		base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub))
	u, err := NewWGUplink("x", conf, netip.MustParseAddr("10.9.0.2"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if u.Healthy() {
		t.Fatal("new uplink reported healthy before any probe")
	}
}
