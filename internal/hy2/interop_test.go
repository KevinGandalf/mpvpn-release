package hy2

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"testing"
)

// TestRunServer runs the server for a manual interop test with a real
// Hysteria 2 client: HY2_INTEROP=1 go test -run TestRunServer ./internal/hy2
func TestRunServer(t *testing.T) {
	if os.Getenv("HY2_INTEROP") == "" {
		t.Skip("manual")
	}
	tl, _ := net.Listen("tcp4", "127.0.0.1:47001")
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	ul, _ := net.ListenPacket("udp4", "127.0.0.1:47002")
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := ul.ReadFrom(b)
			if err != nil {
				return
			}
			ul.WriteTo(b[:n], a)
		}
	}()
	s, err := Start(Options{Listen: "127.0.0.1:47443", HTTPS: true, CacheDir: t.TempDir(), allowLoopback: true,
		Auth: func(pw string) (string, bool) { return "x", pw == "geheim" }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fmt.Println("READY")
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	<-ch
}
