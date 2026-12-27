package web

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/auth"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/dns"
	"github.com/KevinGandalf/mpvpn-Full/internal/ipv6ra"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	mdns "github.com/miekg/dns"
)

type fakeWatch struct {
	rs    []ipv6ra.Router
	asked int
}

func (f *fakeWatch) Routers() ([]ipv6ra.Router, string) { return f.rs, "" }
func (f *fakeWatch) Ask() error                         { f.asked++; return nil }

type nxConn struct {
	net.PacketConn
	rcode int
}

func (c *nxConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	m := new(mdns.Msg)
	if err := m.Unpack(b); err != nil {
		return 0, err
	}
	c.rcode = m.Rcode
	return len(b), nil
}

func leakServer(t *testing.T, wan string) (*AdminServer, *fakeWatch) {
	old, oldWait := leakWAN, leakAskWait
	t.Cleanup(func() { leakWAN, leakAskWait = old, oldWait })
	leakAskWait = time.Millisecond
	leakWAN = func(context.Context, *AdminServer) (string, error) {
		if wan == "" {
			return "", errors.New("down")
		}
		return wan, nil
	}
	s := testAdmin(t)
	f := &fakeWatch{}
	s.ipv6, s.dnsHandler = f, dns.New(config.DNSConfig{}, nil, nil, nil)
	return s, f
}

// deviceTest runs a test in which n of the four names reach the resolver.
func deviceTest(t *testing.T, s *AdminServer, n int, result string) (d deviceLeak, body string) {
	t.Helper()
	var st struct {
		Token string   `json:"token"`
		DNS   []string `json:"dns"`
	}
	rr := call(t, s.handleLeakDeviceStart, "POST", "/x", "")
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil || len(st.DNS) != leakProbes {
		t.Fatalf("start: %d %s", rr.Code, rr.Body)
	}
	for _, name := range st.DNS[:n] {
		q := new(mdns.Msg)
		q.SetQuestion(strings.ToUpper(name)+".", mdns.TypeA)
		b, _ := q.Pack()
		c := &nxConn{}
		s.dnsHandler.HandleUDP(c, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5}, b, "", uplink.FlowKey{})
		if c.rcode != mdns.RcodeNameError {
			t.Fatalf("probe answered with %d", c.rcode)
		}
	}
	rr = call(t, s.handleLeakDeviceResult, "POST", "/x", `{"token":"`+st.Token+`",`+result+`}`)
	if err := json.Unmarshal(rr.Body.Bytes(), &d); err != nil || rr.Code != 200 {
		t.Fatalf("result: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleLeakDeviceResult, "POST", "/x", `{"token":"`+st.Token+`"}`); rr.Code != 409 {
		t.Fatalf("token used twice: %d", rr.Code)
	}
	return d, rr.Body.String()
}

func TestDeviceLeakVerdicts(t *testing.T) {
	for _, c := range []struct {
		name, wan, result string
		probes            int
		ipv6, dns, webrtc string
	}{
		{"tight", "91.0.0.1", `"webrtc":true,"addrs":["abc.local","0.0.0.0","185.1.1.1"]`, 4, "ok", "ok", "ok"},
		{"real address", "91.0.0.1", `"webrtc":true,"addrs":["185.1.1.1","91.0.0.1"]`, 4, "ok", "ok", "leak"},
		{"ipv6 reachable, router DNS", "91.0.0.1", `"ipv6":true,"webrtc":false`, 0, "leak", "leak", "none"},
		{"ipv6 through WebRTC", "91.0.0.1", `"webrtc":true,"addrs":["2001:4860::1","185.1.1.1"]`, 2, "leak", "partial", "leak"},
		{"only local addresses", "91.0.0.1", `"webrtc":true,"addrs":["192.168.1.20","fd00::2","fe80::1"]`, 4, "ok", "ok", "none"},
		{"WAN address unknown", "", `"webrtc":true,"addrs":["185.1.1.1"]`, 4, "ok", "ok", "unknown"},
	} {
		s, _ := leakServer(t, c.wan)
		d, body := deviceTest(t, s, c.probes, c.result)
		if d.IPv6 != c.ipv6 || d.DNS != c.dns || d.WebRTC != c.webrtc {
			t.Errorf("%s: %s", c.name, body)
		}
		if c.webrtc != "leak" && c.wan != "" && strings.Contains(body, c.wan) {
			t.Errorf("%s: answer contains the WAN address: %s", c.name, body)
		}
	}
}

func TestLeakLAN(t *testing.T) {
	s, f := leakServer(t, "91.0.0.1")
	f.rs = []ipv6ra.Router{{MAC: "2c:91:ab:00:00:01", Iface: "eth0", Network: "LAN", Internet: true}}
	deviceTest(t, s, 4, `"webrtc":false`)
	if rr := call(t, s.handleLeakLAN, "GET", "/x", ""); !strings.Contains(rr.Body.String(), `"ip":"192.0.2.1"`) || s.ipv6Warnings() != 1 {
		t.Fatalf("%s %d", rr.Body, s.ipv6Warnings())
	}
	if rr := call(t, s.handleLeakIPv6, "PUT", "/x", `{"mac":"2C:91:AB:00:00:01","ignore":true}`); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"ignored":true`) || s.ipv6Warnings() != 0 {
		t.Fatalf("hide: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleLeakIPv6, "PUT", "/x", `{"mac":"2c:91:ab:00:00:01"}`); rr.Code != 200 || s.ipv6Warnings() != 1 {
		t.Fatalf("show again: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleLeakIPv6, "PUT", "/x", `{"mac":"x"}`); rr.Code != 400 {
		t.Fatalf("bad mac: %d", rr.Code)
	}
	if rr := call(t, s.handleLeakIPv6, "POST", "/x", ""); rr.Code != 200 || f.asked != 1 {
		t.Fatalf("ask: %d", rr.Code)
	}
	// No-Log keeps nothing about devices
	s, _ = leakServer(t, "")
	s.running = &config.Config{}
	s.running.Logging.NoLog = true
	deviceTest(t, s, 4, `"webrtc":false`)
	if len(s.leaks.devices) != 0 {
		t.Fatal("no_log: result kept")
	}
	// not available (RAM-disk, no gateway)
	s.ipv6 = nil
	if rr := call(t, s.handleLeakLAN, "GET", "/x", ""); !strings.Contains(rr.Body.String(), `"available":false`) {
		t.Fatal(rr.Body)
	}
	for _, h := range []http.HandlerFunc{s.handleLeakPage, s.handleLeakDeviceStart, s.handleLeakDeviceResult} {
		if rr := call(t, h, "POST", "/x", "{}"); rr.Code != 404 {
			t.Fatalf("available without the watch: %d", rr.Code)
		}
	}
}

// Without login a device reaches its own test and nothing else.
func TestLeakPublicPaths(t *testing.T) {
	s := testAdmin(t)
	m := auth.New(s.store)
	h := m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(299) }), leakPublicPaths)
	for p, want := range map[string]bool{"/leaktest": true, "/api/leaktest/device": true, "/api/leaktest/device/result": true,
		"/api/leaktest": false, "/api/leaktest/lan": false, "/api/leaktest/ipv6": false, "/api/leaktest/device/": false} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", p, nil))
		if (rr.Code == 299) != want {
			t.Errorf("%s: %d", p, rr.Code)
		}
	}
}
