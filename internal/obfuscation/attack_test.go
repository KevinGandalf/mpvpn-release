package obfuscation

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// A prober sees an ordinary nginx, whatever it tries; a tunnel client cannot
// make the relay buffer more than a datagram.
func TestProbing(t *testing.T) {
	site := t.TempDir()
	_ = os.MkdirAll(filepath.Join(site, "files"), 0o755)
	_ = os.WriteFile(filepath.Join(site, "index.html"), []byte("<h1>Praxis</h1>"), 0o644)
	_ = os.WriteFile(filepath.Join(site, "files", "list-me.txt"), []byte("x"), 0o644)
	for name, decoy := range map[string]string{"built-in": "", "directory": site} {
		t.Run(name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			srv := NewWithOptions(Options{Listen: "127.0.0.1:0", Target: pc.LocalAddr().String(), Token: "t0ken", Path: "/s3cret", Decoy: decoy, Cache: t.TempDir()})
			go srv.Start()
			defer srv.Shutdown(context.Background())
			for i := 0; i < 100 && srv.Addr() == nil; i++ {
				time.Sleep(20 * time.Millisecond)
			}
			tc := &tls.Config{InsecureSkipVerify: true}
			hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
			get := func(method, p string, h http.Header) (int, string) {
				req, _ := http.NewRequest(method, "https://"+srv.Addr().String()+p, nil)
				for k, v := range h {
					req.Header[k] = v
				}
				r, err := hc.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer r.Body.Close()
				b, _ := io.ReadAll(r.Body)
				if r.Header.Get("Server") != "nginx" || r.Header.Get("X-Content-Type-Options") != "" {
					t.Errorf("%s %s: headers %v", method, p, r.Header)
				}
				return r.StatusCode, string(b)
			}
			_, want := get("GET", "/nothing-here", nil)
			if !strings.Contains(want, "<center>nginx</center>") {
				t.Errorf("404 page: %q", want)
			}
			ws := http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}}
			bad := ws.Clone()
			bad.Set("X-MPVPN-Token", "wrong")
			for _, h := range []http.Header{nil, ws, bad} {
				if code, body := get("GET", "/s3cret", h); code != 404 || body != want {
					t.Errorf("the secret path answers differently: %d %q", code, body)
				}
			}
			if code, body := get("GET", "/files/", nil); code != 404 || strings.Contains(body, "list-me") {
				t.Errorf("directory listing: %d %q", code, body)
			}
			if code, _ := get("POST", "/", nil); code != 405 {
				t.Errorf("POST: %d", code)
			}

			c, _, err := (&websocket.Dialer{TLSClientConfig: tc}).Dial("wss://"+srv.Addr().String()+"/s3cret", http.Header{"X-MPVPN-Token": {"t0ken"}})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.WriteMessage(websocket.BinaryMessage, make([]byte, maxDatagram+1))
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, _, err := c.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseMessageTooBig) {
				t.Errorf("oversized message: %v", err)
			}
		})
	}
}
