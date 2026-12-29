package webproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
)

// rig: a proxy whose uplink leads to local test servers. Names resolve to
// the public address 203.0.113.x; Dial maps ports 80/443 to the servers.
type rig struct {
	*Server
	t       *testing.T
	addr    string
	network string
	scope   string
	mu      sync.Mutex
	dials   []string
	open    atomic.Int64
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func newRig(t *testing.T, plain, secure string, change func(*Options)) *rig {
	t.Helper()
	r := &rig{t: t, network: "lan"}
	names := map[string][]netip.Addr{
		"site.example":   {netip.MustParseAddr("203.0.113.1")},
		"rebind.example": {netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("100.100.1.1")},
		"sink.example":   {netip.MustParseAddr("0.0.0.0")},
		"dead.example":   {netip.MustParseAddr("203.0.113.99")},
	}
	r.Server = New(Backend{
		Resolve: func(_ context.Context, _ netip.Addr, h string) ([]netip.Addr, error) {
			if a := names[h]; a != nil {
				return a, nil
			}
			return nil, errors.New("no such name")
		},
		Dial: func(src netip.Addr, host string, dst netip.AddrPort) (net.Conn, func(), error) {
			r.mu.Lock()
			r.dials = append(r.dials, fmt.Sprintf("%s %s %s", src, host, dst))
			r.mu.Unlock()
			if dst.Addr().String() == "203.0.113.99" {
				return nil, nil, errors.New("refused")
			}
			to := plain
			if dst.Port() == 443 {
				to = secure
			}
			c, err := net.Dial("tcp", to)
			if err != nil {
				return nil, nil, err
			}
			r.open.Add(1)
			return c, func() { r.open.Add(-1) }, nil
		},
		Network: func(netip.Addr) string { return r.network },
		Scope:   func(netip.Addr) string { return r.scope },
		Deny:    func(d netip.AddrPort) bool { return d.Addr().String() == "9.9.9.9" },
		Domains: func() []string { return []string{"lan", "büro\"x"} },
	})
	o := Options{Proxy: config.ProxyConfig{Enabled: true, Port: freePort(t)}}
	if change != nil {
		change(&o)
	}
	if err := r.Apply(o); err != nil {
		t.Fatal(err)
	}
	r.addr = fmt.Sprintf("127.0.0.1:%d", o.Proxy.Port)
	t.Cleanup(r.Close)
	return r
}

func (r *rig) client() *http.Client {
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: r.addr}), DisableCompression: true,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	r.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func (r *rig) get(u string, hdr ...string) (int, string, http.Header) {
	r.t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := r.client().Do(req)
	if err != nil {
		r.t.Fatalf("%s: %v", u, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		r.t.Fatalf("%s: %v", u, err)
	}
	return resp.StatusCode, string(b), resp.Header
}

func host(s *httptest.Server) string { return strings.SplitN(s.URL, "://", 2)[1] }

func TestForwardAndTunnel(t *testing.T) {
	var seen http.Header
	var query string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, query = r.Header.Clone(), r.URL.RawQuery
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s %s", r.Method, r.Host, r.URL.Path, b)
	})
	plain, secure := httptest.NewServer(h), httptest.NewTLSServer(h)
	defer plain.Close()
	defer secure.Close()
	r := newRig(t, host(plain), host(secure), nil)

	code, body, _ := r.get("http://site.example/a?x=1;y=%zz", "Proxy-Authorization", "Basic eA==", "Connection", "X-Hop", "X-Hop", "1")
	if code != 200 || body != "GET site.example /a " || query != "x=1;y=%zz" {
		t.Errorf("forward: %d %q query %q", code, body, query)
	}
	for _, k := range []string{"X-Forwarded-For", "Via", "Forwarded", "Proxy-Authorization", "Proxy-Connection", "X-Hop"} {
		if seen.Get(k) != "" {
			t.Errorf("the website sees %s: %q", k, seen.Get(k))
		}
	}
	resp, err := r.client().Post("https://site.example/b", "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "POST site.example /b hello" {
		t.Errorf("tunnel: %q", b)
	}
	// the name reaches the rules, the address is the resolved one
	if got := strings.Join(r.dials, "|"); got != "127.0.0.1 site.example 203.0.113.1:80|127.0.0.1 site.example 203.0.113.1:443" {
		t.Errorf("dials: %s", got)
	}
	st := r.Status()
	if st.Requests != 2 || st.Tunnels != 1 || len(st.Clients) != 1 || st.Clients[0].Requests != 2 || st.Bytes == 0 {
		t.Errorf("status: %+v", st)
	}
	// every limiter slot is given back
	r.Close()
	for i := 0; i < 100 && r.open.Load() != 0; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if n := r.open.Load(); n != 0 {
		t.Errorf("%d connections still counted after Close", n)
	}
}

func (r *rig) connect(target string) (int, net.Conn) {
	r.t.Helper()
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
	if err != nil {
		r.t.Fatal(err)
	}
	return resp.StatusCode, c
}

// The proxy must not be a way into the LAN, other VLANs, the box, or past
// the DNS blocks.
func TestRefusedTargets(t *testing.T) {
	r := newRig(t, "127.0.0.1:1", "127.0.0.1:1", nil)
	for target, want := range map[string]int{
		"127.0.0.1:8443":         403,
		"192.168.1.1:443":        403,
		"10.10.0.1:443":          403,
		"172.16.0.1:443":         403,
		"169.254.169.254:80":     403,
		"100.100.100.100:443":    403,
		"0.0.0.0:443":            403,
		"224.0.0.1:443":          403,
		"255.255.255.255:443":    403,
		"[::1]:443":              403,
		"[::ffff:10.0.0.1]:443":  403,
		"[2001:4860::8888]:443":  403,
		"rebind.example:443":     403,
		"9.9.9.9:443":            403, // Deny
		"site.example:25":        403, // port
		"sink.example:443":       502,
		"unknown.example:443":    502,
		"dead.example:443":       502,
		"site.example":           400,
		"site.example:0":         400,
		"a..b:443":               400,
		"2130706433:443":         502, // numeric host: a name, never an address
		"site.example%00.x:443":  400,
		"[fe80::1%25eth0]:443":   403,
		"site.example:443443443": 400,
	} {
		if got, _ := r.connect(target); got != want {
			t.Errorf("CONNECT %s = %d, want %d", target, got, want)
		}
	}
	if len(r.dials) != 1 || !strings.Contains(r.dials[0], "dead.example") {
		t.Errorf("dialled: %v", r.dials)
	}
	if code, _, _ := r.get("http://192.168.1.1/"); code != 403 {
		t.Errorf("GET to the LAN = %d", code)
	}
	_, body, _ := r.get("http://unknown.example/", "Accept-Language", "de-DE,de")
	if !strings.Contains(body, "existiert nicht") {
		t.Errorf("German page: %q", body)
	}
}

func TestNetworksAndLiveChange(t *testing.T) {
	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	var o Options
	r := newRig(t, "", echo.Addr().String(), func(x *Options) { x.Proxy.Networks = []string{"lan"}; o = *x })
	code, c := r.connect("site.example:443")
	if code != 200 {
		t.Fatal(code)
	}
	buf := make([]byte, 4)
	c.Write([]byte("ping"))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("tunnel: %v %q", err, buf)
	}
	// the network loses its permission: open tunnels end, new ones are refused
	o.Proxy.Networks = []string{"10"}
	if err := r.Apply(o); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(buf); err == nil {
		t.Error("tunnel survived the change")
	}
	if code, _ := r.connect("site.example:443"); code != 403 {
		t.Errorf("not allowed network = %d", code)
	}
	r.network = "10"
	if code, _ := r.connect("site.example:443"); code != 200 {
		t.Errorf("VLAN 10 = %d", code)
	}
	// off: nothing listens
	o.Proxy.Enabled = false
	if err := r.Apply(o); err != nil {
		t.Fatal(err)
	}
	if c, err := net.Dial("tcp", r.addr); err == nil {
		c.Close()
		t.Error("still listening after switching off")
	}
	// a taken port is reported and does not crash
	o.Proxy.Enabled, o.Proxy.Port = true, echo.Addr().(*net.TCPAddr).Port
	if err := r.Apply(o); err == nil || r.Status().Error == "" || r.Status().Running {
		t.Errorf("taken port: %v %+v", err, r.Status())
	}
}

func TestPAC(t *testing.T) {
	r := newRig(t, "", "", nil)
	for _, p := range []string{"/wpad.dat", "/proxy.pac"} {
		resp, err := http.Get("http://" + r.addr + p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		s := string(b)
		if resp.Header.Get("Content-Type") != "application/x-ns-proxy-autoconfig" || !strings.Contains(s, `return "PROXY `+r.addr+`";`) || !strings.Contains(s, `dnsDomainIs(host, ".lan")`) || !strings.Contains(s, `/^100\.(6[4-9]`) {
			t.Errorf("%s: %s", p, s)
		}
		if strings.Contains(s, "; DIRECT") || !strings.Contains(s, `\"x"`) {
			t.Errorf("fallback or quoting: %s", s)
		}
	}
	resp, _ := http.Get("http://" + r.addr + "/other")
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("other page = %d", resp.StatusCode)
	}
}

func TestCache(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		switch r.URL.Path {
		case "/fresh":
			w.Header().Set("Cache-Control", "max-age=60")
		case "/etag":
			w.Header().Set("ETag", `"v1"`)
			if r.Header.Get("If-None-Match") == `"v1"` {
				w.WriteHeader(304)
				return
			}
		case "/cookie":
			w.Header().Set("Cache-Control", "max-age=60")
			w.Header().Set("Set-Cookie", "a=b")
		case "/private":
			w.Header().Set("Cache-Control", "private, max-age=60")
		case "/vary":
			w.Header().Set("Cache-Control", "max-age=60")
			w.Header().Set("Vary", "Accept-Language")
		case "/cut":
			w.Header().Set("Cache-Control", "max-age=60")
			w.Header().Set("Content-Length", "1000")
			fmt.Fprint(w, "short")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		fmt.Fprintf(w, "%s #%d", r.URL.Path, n)
	}))
	defer srv.Close()
	r := newRig(t, host(srv), "", nil)
	asked := func(f func()) int64 { a := hits.Load(); f(); return hits.Load() - a }
	twice := func(path string, hdr ...string) int64 {
		return asked(func() { r.get("http://site.example"+path, hdr...); r.get("http://site.example"+path, hdr...) })
	}
	if n := twice("/fresh"); n != 1 {
		t.Errorf("fresh answer: server asked %d times", n)
	}
	if _, body, h := r.get("http://site.example/fresh"); body != "/fresh #1" || h.Get("Age") == "" {
		t.Errorf("cached answer %q age %q", body, h.Get("Age"))
	}
	if n := asked(func() { r.get("http://site.example/fresh", "Cache-Control", "no-cache") }); n != 1 {
		t.Error("reload was answered from the cache")
	}
	if n := asked(func() { r.get("http://site.example/fresh", "Cookie", "s=1") }); n != 1 {
		t.Error("request with a cookie was answered from the cache")
	}
	_, first, _ := r.get("http://site.example/etag")
	code, second, _ := r.get("http://site.example/etag")
	if code != 200 || first != second {
		t.Errorf("revalidated: %d %q / %q", code, first, second)
	}
	for _, p := range []string{"/cookie", "/private", "/plain"} {
		if n := twice(p); n != 2 {
			t.Errorf("%s: server asked %d times, want 2", p, n)
		}
	}
	if n := twice("/fresh2", "Authorization", "x"); n != 2 {
		t.Error("credentials cached")
	}
	if n := asked(func() {
		r.get("http://site.example/vary", "Accept-Language", "de")
		r.get("http://site.example/vary", "Accept-Language", "en")
	}); n != 2 {
		t.Error("Vary ignored")
	}
	// another VLAN pool does not get this one's answers
	r.scope = "10"
	if n := asked(func() { r.get("http://site.example/fresh") }); n != 1 {
		t.Error("cache shared between VLAN pools")
	}
	r.scope = ""
	// POST invalidates
	if n := asked(func() {
		resp, err := r.client().Post("http://site.example/fresh", "text/plain", strings.NewReader("x"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		r.get("http://site.example/fresh")
	}); n != 2 {
		t.Errorf("after POST: %d", n)
	}
	// an answer that breaks off is never stored
	for i := 0; i < 2; i++ {
		if resp, err := r.client().Get("http://site.example/cut"); err != nil {
			t.Error(err)
		} else {
			if _, err := io.ReadAll(resp.Body); err == nil {
				t.Error("cut answer looked complete to the client")
			}
			resp.Body.Close()
		}
	}
	r.cache.mu.Lock()
	stored, pending := r.cache.items[" http://site.example/cut"] != nil, r.cache.pending
	r.cache.mu.Unlock()
	if stored || pending != 0 {
		t.Errorf("cut answer: stored %v, pending %d", stored, pending)
	}
	r.Purge()
	if n := asked(func() { r.get("http://site.example/fresh") }); n != 1 {
		t.Error("purge")
	}
}

func TestCacheLimitsAndNoLog(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Cache-Control", "max-age=60")
		w.Write(make([]byte, 200<<10))
	}))
	defer srv.Close()
	one := 1
	var o Options
	r := newRig(t, host(srv), "", func(x *Options) { x.Proxy.CacheMB = &one; o = *x })
	for i := 0; i < 20; i++ {
		r.get(fmt.Sprintf("http://site.example/%d", i))
	}
	if st := r.Status(); st.CacheSize > st.CacheMax || st.CacheMax != 1<<20 || st.CacheEntries < 3 {
		t.Errorf("limit: %+v", st)
	}
	// parallel downloads together stay within a quarter of the cache
	c := newCache()
	c.resize(1 << 20)
	if !c.reserve(200<<10) || c.reserve(100<<10) {
		t.Error("collection budget")
	}
	o.NoLog = true
	if err := r.Apply(o); err != nil {
		t.Fatal(err)
	}
	a := hits.Load()
	r.get("http://site.example/19")
	r.get("http://site.example/19")
	if st := r.Status(); hits.Load()-a != 2 || st.CacheSize != 0 || len(st.Clients) != 0 {
		t.Errorf("no-log: %d %+v", hits.Load()-a, st)
	}
}
