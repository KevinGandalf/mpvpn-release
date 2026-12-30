package web

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/app"
	"github.com/KevinGandalf/mpvpn-win/internal/check"
	"github.com/KevinGandalf/mpvpn-win/internal/providertest"
	"github.com/KevinGandalf/mpvpn-win/internal/updater"
	"github.com/KevinGandalf/mpvpn-win/internal/wfp"

	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type fakeLock struct{ on bool }

func (l *fakeLock) Locked() (bool, error) { return l.on, nil }
func (l *fakeLock) Engage(bool) error     { l.on = true; return nil }
func (l *fakeLock) Release() error        { l.on = false; return nil }

type fakeAutostart struct{ on atomic.Bool }

func (a *fakeAutostart) Enabled() bool     { return a.on.Load() }
func (a *fakeAutostart) Set(on bool) error { a.on.Store(on); return nil }

type fakeNet struct{}

func (fakeNet) Open(mtu int) (stack.LinkEndpoint, error) {
	return channel.New(16, uint32(mtu), ""), nil
}
func (fakeNet) Capture(int, wfp.Mode) error      { return nil }
func (fakeNet) Protect(wfp.Mode) error           { return nil }
func (fakeNet) Protection() (wfp.Mode, error)    { return wfp.Mode{Kill: true}, nil }
func (fakeNet) Info() (string, netip.Addr, bool) { return "Ethernet", netip.Addr{}, true }
func (fakeNet) StopCapture(bool)                 {}
func (fakeNet) Close()                           {}

const secretKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="

const conf = "[Interface]\nPrivateKey = " + secretKey + "\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = 127.0.0.1:9\nAllowedIPs = 0.0.0.0/0\n"

func start(t *testing.T) (*Server, string) {
	a, err := app.New(t.TempDir(), func(func(string)) (app.Net, error) { return fakeNet{}, nil }, &fakeLock{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Shutdown)
	l, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{App: a, Secret: "own", Version: "test", Logs: func() string { return "zeile" }, Quit: func() {}, Autostart: &fakeAutostart{}, Updates: updater.New("test", t.TempDir(), a.Dial)}
	go s.Serve(l)
	t.Cleanup(func() { l.Close() })
	base := "http://" + l.Addr().String()
	req, _ := http.NewRequest("POST", base+"/own/ticket", nil)
	req.Header.Set("X-MPVPN-Secret", "own")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	return s, string(b)
}

func do(t *testing.T, c *http.Client, method, url, body string, h map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	for k, v := range h {
		if k == "Host" {
			req.Host = v
		}
		req.Header.Set(k, v)
	}
	r, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

func TestOnlyTheOwnPageGetsIn(t *testing.T) {
	s, ticket := start(t)
	base := "http://" + s.addr.String()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	x := map[string]string{"X-MPVPN": "1"}

	if code, _ := do(t, c, "GET", base+"/api/status", "", nil); code != 401 {
		t.Errorf("status without login: %d", code)
	}
	if code, _ := do(t, c, "GET", base+"/open/wrong", "", nil); code != 401 {
		t.Errorf("wrong ticket: %d", code)
	}
	if code, _ := do(t, c, "POST", base+"/own/ticket", "", nil); code != 403 {
		t.Errorf("ticket without secret: %d", code)
	}
	if code, b := do(t, c, "GET", ticket, "", nil); code != 200 || !strings.Contains(b, "Leak-Test") {
		t.Fatalf("login: %d", code)
	}
	if code, _ := do(t, &http.Client{}, "GET", ticket, "", nil); code != 401 {
		t.Errorf("ticket worked twice: %d", code)
	}
	add := fmt.Sprintf(`{"name":"eins","conf":%q}`, conf)
	if code, _ := do(t, c, "POST", base+"/api/tunnel/add", add, nil); code != 403 {
		t.Errorf("without header: %d", code)
	}
	if code, _ := do(t, c, "POST", base+"/api/tunnel/add", add, map[string]string{"X-MPVPN": "1", "Origin": "http://evil.example"}); code != 403 {
		t.Errorf("foreign origin: %d", code)
	}
	if code, _ := do(t, c, "GET", base+"/api/status", "", map[string]string{"Host": "evil.example"}); code != 403 {
		t.Errorf("foreign host: %d", code)
	}
	if code, b := do(t, c, "POST", base+"/api/tunnel/add", add, x); code != 200 || strings.Contains(b, secretKey) || !strings.Contains(b, "127.0.0.1:9") {
		t.Errorf("add: %d %s", code, b)
	}
	if code, b := do(t, c, "GET", base+"/api/check", "", nil); code != 200 || !strings.Contains(b, "Webinterface") {
		t.Errorf("check: %d %s", code, b)
	}
}

func TestJudge(t *testing.T) {
	line := app.Exit{IP: "80.1.2.3"}
	tun := []app.Exit{{Name: "a", IP: "185.1.1.1"}}
	state := func(rs []check.Result, id string) string {
		for _, r := range rs {
			if r.ID == id {
				return r.State
			}
		}
		return ""
	}
	good := Judge(4, false, true, []string{"x.local", "192.168.1.5", "185.1.1.1"}, line, tun)
	for _, id := range []string{"ip", "ipv6", "dns", "webrtc"} {
		if s := state(good, id); s != check.OK {
			t.Errorf("%s: %s", id, s)
		}
	}
	bad := Judge(0, true, true, []string{"80.1.2.3"}, line, []app.Exit{{Name: "a", IP: "80.1.2.3"}})
	for id, want := range map[string]string{"ip": check.Bad, "ipv6": check.Bad, "dns": check.Warn, "webrtc": check.Bad} {
		if s := state(bad, id); s != want {
			t.Errorf("%s: %s", id, s)
		}
	}
	if s := state(Judge(4, false, true, []string{"2a02:1::5"}, line, tun), "ipv6"); s != check.Bad {
		t.Errorf("IPv6 through WebRTC: %s", s)
	}
}

// TestDemo serves the page for a look in a browser: MPVPN_DEMO=<file>.
func TestDemo(t *testing.T) {
	f := os.Getenv("MPVPN_DEMO")
	if f == "" {
		t.Skip("only by hand")
	}
	providertest.Start(t)
	s, ticket := start(t)
	s.App.Add("Berlin", conf)
	s.App.Add("Zürich <b>", conf)
	os.WriteFile(f, []byte(ticket), 0o600)
	time.Sleep(40 * time.Second)
}
