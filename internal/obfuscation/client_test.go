package obfuscation

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

func serverPin(t *testing.T, addr string) string {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sum := sha256.Sum256(c.ConnectionState().PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:])
}

func TestParseSection(t *testing.T) {
	conf := `[Interface]
PrivateKey = x
[Peer]
PublicKey = y
Endpoint = 1.2.3.4:51820
[Obfuscation]
URL = wss://edge.example.com/s3cret
Token = abc
Mode = always
Pin = AA:BB
`
	// Pin too short → error.
	if _, err := Parse(conf); err == nil {
		t.Fatal("expected bad pin error")
	}
	good := `[Obfuscation]
URL = wss://edge.example.com/s3cret
Token = sekret
`
	c, err := Parse(good)
	if err != nil || c == nil || c.URL == "" || c.Token != "sekret" || c.Mode != "auto" {
		t.Fatalf("parse: %+v %v", c, err)
	}
	if c2, err := Parse("[Interface]\nPrivateKey=x\n"); err != nil || c2 != nil {
		t.Fatalf("no section: %+v %v", c2, err)
	}
}

// End to end over loopback: wrap a UDP echo through the WebSocket server.
func TestWrapRoundTrip(t *testing.T) {
	// UDP echo as the "WireGuard socket".
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()

	srv := NewWithOptions(Options{Mode: "websocket", Listen: "127.0.0.1:0", Target: pc.LocalAddr().String(), Token: "t0ken", Path: "/s3cret"})
	go srv.Start()
	defer srv.Shutdown(context.Background())
	var addr net.Addr
	for i := 0; i < 50 && addr == nil; i++ {
		time.Sleep(20 * time.Millisecond)
		addr = srv.Addr()
	}
	if addr == nil {
		t.Fatal("server did not start")
	}

	pin := serverPin(t, addr.String())
	cfg := &ClientConfig{URL: "wss://" + addr.String() + "/s3cret", Token: "t0ken", Mode: "always", Pin: pin}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := Dial(ctx, cfg, func(ctx context.Context, network, a string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, a)
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if err := c.WriteDatagram([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	done := make(chan []byte, 1)
	go func() { p, _ := c.ReadDatagram(); done <- p }()
	select {
	case p := <-done:
		if string(p) != "echo:ping" {
			t.Fatalf("got %q", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no echo")
	}

	// Wrong token and wrong path get the decoy page, not the tunnel.
	bad := &ClientConfig{URL: "wss://" + addr.String() + "/s3cret", Token: "wrong", Mode: "always", Pin: pin}
	if _, err := Dial(ctx, bad, nil); err == nil {
		t.Fatal("wrong token accepted")
	}
}
