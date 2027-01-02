package main

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/hy2"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/tgproxy"
	"github.com/quic-go/quic-go/http3"
)

func TestTelegramApply(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMasterKey(make([]byte, 32))
	tp := newTelegramProxy(&stack.Ingress{})
	defer func() { tp.Close(); tgProxy.Store(nil) }()
	l, err := net.Listen("tcp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	guard := func(c *config.Config) (g stack.InputGuard) { guardTelegram(&g, c); return }

	c := config.Config{Telegram: config.TelegramConfig{Mode: "both", Port: port}}
	c.RoadWarrior.Enabled = true
	// port taken: not running, and the firewall does not open it
	run := c
	tp.apply(&run, db)
	if g := guard(&run); run.Telegram.Mode != "web" || g.Telegram != 0 || tp.socks.Status().Error == "" {
		t.Errorf("%q %+v", run.Telegram.Mode, g)
	}
	l.Close()
	run = c
	tp.apply(&run, db)
	if g := guard(&run); g.Telegram != port || g.TelegramLAN || g.TelegramAddr.String() != "10.255.78.1" || !slices.Contains(g.TCP, port) || !tp.socks.Status().Running {
		t.Errorf("%+v %+v", g, tp.socks.Status())
	}
	if *tp.webProblem.Load() != "h3" {
		t.Error(*tp.webProblem.Load())
	}
	// without the road-warrior access nobody could use it
	c.RoadWarrior.Enabled = false
	run = c
	tp.apply(&run, db)
	if tp.socks.Status().Running || guard(&run).Telegram != 0 {
		t.Error("running without tunnel and LAN")
	}
	c.Telegram.LAN = true
	run = c
	tp.apply(&run, db)
	if g := guard(&run); !tp.socks.Status().Running || !g.TelegramLAN || g.TelegramAddr.IsValid() {
		t.Error("LAN only")
	}
}

// The proxy sits in front of the camouflage website of the real server.
func TestTelegramBehindSite(t *testing.T) {
	w := tgproxy.NewWeb(nil)
	key, path := make([]byte, 16), tgproxy.NewPath()
	w.Apply(tgproxy.WebOptions{Enabled: true, Host: "127.0.0.1", Path: path, Access: []tgproxy.Access{{Name: "a", Key: key}}})
	s, err := hy2.Start(hy2.Options{Listen: "127.0.0.1:0", HTTPS: true, CacheDir: t.TempDir(), Auth: func(string) (string, bool) { return "", false }, Front: w.Handler})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	hc := &http.Client{Transport: insecureTransport()}
	get := func(p string) (int, string, string) {
		r, err := hc.Get("https://" + s.TCPAddr().String() + p)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b), r.Header.Get("Server")
	}
	cred := "?bridge=" + tgproxy.Bridge(key, "127.0.0.1", path)
	if c, b, _ := get("/" + path + "/" + cred); c != 200 || !strings.Contains(b, "TelegramWebProxy") {
		t.Error("page:", c, b)
	}
	// the same over HTTP/3, which a browser may switch to
	h3 := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer h3.Close()
	page, err := (&http.Client{Transport: h3}).Get("https://" + s.Addr().String() + "/" + path + "/" + cred)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(page.Body)
	m := regexp.MustCompile(`BOOT = '([^']+)'`).FindSubmatch(b)
	if m == nil {
		t.Fatalf("HTTP/3 page: %s", b)
	}
	req, _ := http.NewRequest("POST", "https://"+s.Addr().String()+"/"+path+"/api/v1/session", strings.NewReader("\x10\x00\x00\x00\x00\x00\x00\x01\x01"))
	req.Header.Set("Authorization", "Bearer "+string(m[1]))
	req.Header.Set("Content-Type", "application/octet-stream")
	if r, err := h3.RoundTrip(req); err != nil || r.StatusCode != 200 || r.Header.Get("X-Session-Token") == "" {
		t.Fatal("HTTP/3 session:", r, err)
	}
	c1, b1, s1 := get("/" + cred)         // real credential, wrong place
	c2, b2, s2 := get("/" + path + "/")   // none
	c3, b3, s3 := get("/anything/at/all") // the site's own 404
	if c1 != 404 || c2 != 404 || c3 != 404 || b1 != b3 || b2 != b3 || s1 != s3 || s2 != s3 {
		t.Error("answers differ:", c1, c2, c3, s1, s2, s3)
	}
}

func insecureTransport() *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}
}
