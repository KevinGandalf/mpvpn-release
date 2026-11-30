package uplink

import (
	"context"
	"encoding/base64"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/transport"
	"github.com/KevinGandalf/mpvpn-Full/internal/wgquick"
)

// AmneziaWG 3: header protection (the message types are encrypted), padding
// S1–S4 ≥ 12, header ranges, an I1 imitation packet.
func awg3Params(t *testing.T) string {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i*7 + 3)
	}
	return "Jc = 2\nJmin = 20\nJmax = 40\nS1 = 16\nS2 = 16\nS3 = 16\nS4 = 16\nH1 = 11-20\nH2 = 22\nH3 = 33\nH4 = 44\nI1 = <b 0xc0ffee><r 16>\nHeaderProtectionKey = " + base64.StdEncoding.EncodeToString(k) + "\n"
}

// TestAmneziaWG3EndToEnd: AWG 3 with header protection carries TCP, and a
// client with another header protection key gets no handshake.
func TestAmneziaWG3EndToEnd(t *testing.T) {
	p := awg3Params(t)
	aPriv, aPub := mustWGKey(t)
	bPriv, bPub := mustWGKey(t)
	srvPort := 40281
	srv := "[Interface]\nPrivateKey = " + bPriv + "\nAddress = 10.9.5.2/32\nListenPort = " + strconv.Itoa(srvPort) + "\n" + p + "[Peer]\nPublicKey = " + aPub + "\nAllowedIPs = 10.9.5.1/32\n"
	server, err := NewWGUplink("srv3", srv, netip.MustParseAddr("10.9.5.2"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if server.Status()["type"] != "amneziawg" {
		t.Fatalf("type %v", server.Status()["type"])
	}
	tcpHello(t, server, "10.9.5.2", 18095, "hello awg3")
	sn := &udpSniffer{}
	via := "127.0.0.1:40289"
	sn.start(t, via, "127.0.0.1:"+strconv.Itoa(srvPort))
	cli := "[Interface]\nPrivateKey = " + aPriv + "\nAddress = 10.9.5.1/32\nListenPort = 40282\n" + p + "[Peer]\nPublicKey = " + bPub + "\nAllowedIPs = 10.9.5.2/32\nEndpoint = " + via + "\nPersistentKeepalive = 1\n"
	client, err := NewWGUplink("cli3", cli, netip.MustParseAddr("10.9.5.1"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	dialHello(t, client, "10.9.5.2:18095", "hello awg3", 15*time.Second)
	sn.mu.Lock()
	for _, d := range sn.seen {
		if len(d) == 148 && d[0] == 1 && d[1] == 0 && d[2] == 0 && d[3] == 0 {
			t.Fatal("a WireGuard initiation on the wire")
		}
	}
	sn.mu.Unlock()
	client.Close()

	// same keys, another header protection key: no handshake
	k2 := make([]byte, 32)
	k2[0] = 9
	bad := strings.Replace(strings.Replace(cli, p, strings.Replace(p, p[strings.Index(p, "HeaderProtectionKey = "):], "HeaderProtectionKey = "+base64.StdEncoding.EncodeToString(k2)+"\n", 1), 1), "40282", "40283", 1)
	if bad == cli || !strings.Contains(bad, base64.StdEncoding.EncodeToString(k2)) {
		t.Fatal("test setup: key not replaced")
	}
	bu, err := NewWGUplink("bad3", bad, netip.MustParseAddr("10.9.5.1"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer bu.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if c, derr := bu.DialContext(ctx, "tcp", "10.9.5.2:18095"); derr == nil {
		c.Close()
		t.Fatal("another header protection key got through")
	}
}

// TestTransportFallbackAWG3: header protection hides the message type, the
// fallback still sees the initiation (it goes in one batch with junk/I1).
func TestTransportFallbackAWG3(t *testing.T) {
	p := awg3Params(t)
	aPriv, aPub := mustWGKey(t)
	bPriv, bPub := mustWGKey(t)
	srvPort := 40291
	srv := "[Interface]\nPrivateKey = " + bPriv + "\nAddress = 10.9.6.2/32\nListenPort = " + strconv.Itoa(srvPort) + "\n" + p + "[Peer]\nPublicKey = " + aPub + "\nAllowedIPs = 10.9.6.1/32\n"
	server, err := NewWGUplink("srv3f", srv, netip.MustParseAddr("10.9.6.2"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	tcpHello(t, server, "10.9.6.2", 18096, "hello awg3 fallback")
	dst := "127.0.0.1:" + strconv.Itoa(srvPort)
	cli := "[Interface]\nPrivateKey = " + aPriv + "\nAddress = 10.9.6.1/32\nListenPort = 40292\n" + p + "[Peer]\nPublicKey = " + bPub + "\nAllowedIPs = 10.9.6.2/32\nEndpoint = 127.0.0.1:40299\nPersistentKeepalive = 1\n" +
		"[Transport]\nShadowsocks = ss://aes-256-gcm:pw@" + ssForwarder(t, "aes-256-gcm", "pw", dst) + "\nSwitchAfter = 2\n"
	client, err := NewWGUplink("cli3f", cli, netip.MustParseAddr("10.9.6.1"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	dialHello(t, client, "10.9.6.2:18096", "hello awg3 fallback", 30*time.Second)
	if st := client.Status(); st["transport"] != transport.Shadowsocks {
		t.Fatalf("transport %v", st["transport"])
	}
}

func TestAWGInitHeaderProtection(t *testing.T) {
	f := awgInit("s1=16\nh1=11-20\nheader_protection_key=" + strings.Repeat("ab", 32) + "\n")
	if !f(make([]byte, 164)) || f(make([]byte, 165)) {
		t.Fatal("with header protection only the exact length counts")
	}
	g := awgInit("s1=16\nh1=11\nheader_protection_key=" + strings.Repeat("ab", 32) + "\nrandom_trailers=true\n")
	if g(make([]byte, 164)) || g(make([]byte, 300)) {
		t.Fatal("protected and with trailers: no single-packet guess")
	}
	b := newChainBind("t", &transport.Config{Order: []string{"udp", "socks5"}, SwitchAfter: time.Hour, ProbeEvery: time.Hour}, g)
	b.batchInit = true
	if _, err := b.ParseEndpoint("127.0.0.1:9"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	// a batch (junk + initiation) starts the wait even though g says no
	_ = b.Send([][]byte{make([]byte, 30), make([]byte, 300)}, nil)
	if b.waitSince.Load() == 0 {
		t.Fatal("batch not taken as an initiation")
	}
}

// All AWG values 0 = plain WireGuard (the Amnezia app writes them so).
func TestAmneziaZeroIsWireGuard(t *testing.T) {
	priv, pub := mustWGKey(t)
	c := "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.9.7.1/32\nJc = 0\nJmin = 0\nJmax = 0\nS1 = 0\nS2 = 0\nH1 = 0\nH2 = 0\nH3 = 0\nH4 = 0\n[Peer]\nPublicKey = " + pub + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n"
	if wgquick.IsAmneziaWG(c) {
		t.Fatal("zeros taken as AmneziaWG")
	}
	f, err := wgquick.Parse(c)
	if err != nil || strings.Contains(f.UAPI, "jc=") || f.AmneziaWG {
		t.Fatalf("%v %q", err, f.UAPI)
	}
	f, err = wgquick.Parse(strings.Replace(c, "Jc = 0", "Jc = 3\nJ1 = <b 0x01>\nItime = 60", 1))
	if err != nil || !f.AmneziaWG || strings.Join(f.AWGIgnored, ",") != "j1,itime" {
		t.Fatalf("%v %+v", err, f)
	}
}
