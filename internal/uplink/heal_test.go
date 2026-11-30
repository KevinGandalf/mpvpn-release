package uplink

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

func testKeys(t *testing.T) (priv, pub string) {
	t.Helper()
	var p, peer [32]byte
	_, _ = rand.Read(p[:])
	_, _ = rand.Read(peer[:])
	pk, _ := curve25519.X25519(peer[:], curve25519.Basepoint)
	return base64.StdEncoding.EncodeToString(p[:]), base64.StdEncoding.EncodeToString(pk)
}

func newTestUplink(t *testing.T, extra string) *WGUplink {
	t.Helper()
	priv, pub := testKeys(t)
	conf := fmt.Sprintf("private_key=%s\n%spublic_key=%s\nendpoint=127.0.0.1:9\nallowed_ip=0.0.0.0/0", priv, extra, pub)
	u, err := NewWGUplink("t", conf, netip.MustParseAddr("10.9.0.2"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	return u
}

func TestSelfHealMovesAutoPort(t *testing.T) {
	u := newTestUplink(t, "")
	before := u.ListenPort()
	if err := u.selfHeal(); err != nil {
		t.Fatal(err)
	}
	if after := u.ListenPort(); after == before || after == 0 {
		t.Fatalf("listen port not moved: %d -> %d", before, after)
	}
	if u.Heals() != 1 {
		t.Fatalf("heals = %d", u.Heals())
	}
}

func TestSelfHealKeepsFixedAndPinnedPorts(t *testing.T) {
	p, err := freeUDPPort()
	if err != nil {
		t.Fatal(err)
	}
	fixed := newTestUplink(t, fmt.Sprintf("listen_port=%d\n", p))
	_ = fixed.selfHeal()
	if fixed.ListenPort() != p {
		t.Fatalf("configured listen_port %d was moved to %d", p, fixed.ListenPort())
	}
	pinned := newTestUplink(t, "")
	pinned.PinPort()
	before := pinned.ListenPort()
	_ = pinned.selfHeal()
	if pinned.ListenPort() != before {
		t.Fatal("pinned (obfuscation) port was moved")
	}
}

func TestMaybeHealRateLimited(t *testing.T) {
	old := healInterval
	healInterval = time.Hour
	defer func() { healInterval = old }()
	u := newTestUplink(t, "")
	u.fails.Store(3)
	u.maybeHeal(3)
	u.maybeHeal(3)
	if u.Heals() != 1 {
		t.Fatalf("heals = %d, want 1 within the interval", u.Heals())
	}
	u.healthy.Store(true)
	u.heal.last.Store(0)
	u.maybeHeal(3)
	if u.Heals() != 1 {
		t.Fatal("a healthy uplink must not be healed")
	}
}

func TestPeerEndpointsKeepsHostnames(t *testing.T) {
	priv, pub := testKeys(t)
	q := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + pub + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = de-ber.prod.example.com:51820\n"
	eps := peerEndpoints(q)
	if len(eps) != 1 || eps[0].endpoint != "de-ber.prod.example.com:51820" || len(eps[0].pubHex) != 64 {
		t.Fatalf("peer endpoints = %+v", eps)
	}
}
