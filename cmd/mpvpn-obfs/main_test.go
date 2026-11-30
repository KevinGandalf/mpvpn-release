package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/obfuscation"
)

func TestAppConfig(t *testing.T) {
	in := "[Interface]\nPrivateKey = x\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = y\nAllowedIPs = 0.0.0.0/0\nEndpoint = vps.example.com:51820\n\n[Obfuscation]\nURL = wss://vps.example.com/s\nToken = t\n"
	got := AppConfig(in, "127.0.0.1:51821")
	if strings.Contains(got, "Obfuscation") || strings.Contains(got, "Token") || !strings.Contains(got, "Endpoint = 127.0.0.1:51821") || !strings.Contains(got, "AllowedIPs = 0.0.0.0/0") {
		t.Fatalf("app config:\n%s", got)
	}
}

// WireGuard app ⇄ mpvpn-obfs ⇄ relay (websocket, self-signed, pinned) ⇄ "WireGuard server" (UDP echo),
// including a broken relay connection in the middle.
func TestForwarderRoundTrip(t *testing.T) {
	echo, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			echo.WriteTo(append([]byte("srv:"), buf[:n]...), a)
		}
	}()
	start := func(listen string) *obfuscation.Server {
		s := obfuscation.NewWithOptions(obfuscation.Options{Mode: "websocket", Listen: listen, Target: echo.LocalAddr().String(), Token: "tok-1234567890abcdef", Path: "/s3cret"})
		go s.Start()
		for i := 0; i < 100 && s.Addr() == nil; i++ {
			time.Sleep(20 * time.Millisecond)
		}
		return s
	}
	srv := start("127.0.0.1:0")
	defer srv.Shutdown(context.Background())
	addr := srv.Addr().String()
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(c.ConnectionState().PeerCertificates[0].Raw)
	c.Close()

	local, _ := net.ListenPacket("udp", "127.0.0.1:0")
	f := &Forwarder{Cfg: &obfuscation.ClientConfig{URL: "wss://" + addr + "/s3cret", Token: "tok-1234567890abcdef", Pin: hex.EncodeToString(sum[:]), Mode: "always"},
		Dial: (&net.Dialer{}).DialContext, PC: local}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go f.Run(ctx)

	app, _ := net.Dial("udp", local.LocalAddr().String())
	defer app.Close()
	roundtrip := func(msg string) bool {
		buf := make([]byte, 2048)
		for i := 0; i < 40; i++ { // like WireGuard: resend until an answer comes
			app.Write([]byte(msg))
			app.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			if n, err := app.Read(buf); err == nil && string(buf[:n]) == "srv:"+msg {
				return true
			}
		}
		return false
	}
	if !roundtrip("handshake-1") {
		t.Fatal("no answer through the relay")
	}
	// the relay connection breaks (network change, relay restart): reconnect
	f.drop(f.current())
	if !roundtrip("handshake-2") {
		t.Fatal("no answer after the relay restarted")
	}
}
