package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type memStore struct {
	mu sync.Mutex
	m  map[string]string
}

func newMem() *memStore { return &memStore{m: map[string]string{}} }
func (s *memStore) GetSetting(k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[k], nil
}
func (s *memStore) SetSetting(k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}
func (s *memStore) GetSecret(k string) (string, error) { return s.GetSetting("secret:" + k) }
func (s *memStore) SetSecret(k, v string) error        { return s.SetSetting("secret:"+k, v) }

// put stores an issued certificate for id.
func put(t *testing.T, s *memStore, id string, staging bool, from, to time.Time, names ...string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: from, NotAfter: to}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	b, _ := json.Marshal(pair{Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), Key: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})), Staging: staging})
	_ = s.SetSecret(pairKey+id, string(b))
}

func TestNormalize(t *testing.T) {
	c := Cert{Domains: []string{"Box.Example.org, *.example.org", "box.example.org."}, Challenge: "DNS", Provider: "deSEC", Alias: "_acme-challenge.me.dedyn.io", Use: []string{"obfs", "admin"}}
	if err := Normalize(&c); err != nil || strings.Join(c.Domains, ",") != "box.example.org,*.example.org" || c.Provider != "desec" || c.Alias != "me.dedyn.io" || strings.Join(c.Use, ",") != "admin,obfs" {
		t.Fatalf("%+v %v", c, err)
	}
	c = Cert{Domains: []string{"müller.de"}, Challenge: "http"}
	if err := Normalize(&c); err != nil || c.Domains[0] != "xn--mller-kva.de" {
		t.Fatalf("umlaut: %+v %v", c, err)
	}
	for _, bad := range []Cert{
		{Challenge: "http"},
		{Domains: []string{"box"}, Challenge: "http"},
		{Domains: []string{"192.168.1.2"}, Challenge: "http"},
		{Domains: []string{"nas.lan"}, Challenge: "http"},
		{Domains: []string{"box.fritz.box"}, Challenge: "http"},
		{Domains: []string{"a.*.example.org"}, Challenge: "dns", Provider: "desec"},
		{Domains: []string{"*.example.org"}, Challenge: "http"},
		{Domains: []string{"a.example.org"}, Challenge: "tls"},
		{Domains: []string{"a.example.org"}, Challenge: "dns", Provider: "route53"},
		{Domains: []string{"a.example.org"}, Challenge: "dns", Provider: "hook", Hook: "x.sh"},
		{Domains: []string{"a.example.org"}, Challenge: "dns", Provider: "duckdns"},
		{Domains: []string{"a.duckdns.org", "*.a.duckdns.org"}, Challenge: "dns", Provider: "duckdns"},
		{Domains: []string{"a.example.org"}, Challenge: "http", Use: []string{"mail"}},
	} {
		if err := Normalize(&bad); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}

func TestLookupAndRenewal(t *testing.T) {
	s, now := newMem(), time.Now()
	list := []Cert{
		{ID: "a", Domains: []string{"*.example.org"}, Challenge: "http", Use: []string{UseAdmin}},
		{ID: "b", Domains: []string{"test.example.net"}, Challenge: "http", Staging: true, Use: []string{UseAdmin}},
	}
	b, _ := json.Marshal(list)
	_ = s.SetSetting(listKey, string(b))
	put(t, s, "a", false, now, now.Add(45*24*time.Hour), "*.example.org")
	put(t, s, "b", true, now, now.Add(90*24*time.Hour), "test.example.net")
	m := New(s)
	if m.For(UseAdmin, "box.example.org") == nil || m.For(UseAdmin, "example.org") != nil || m.For(UseH3, "box.example.org") != nil || m.For(UseAdmin, "") != nil {
		t.Fatal("lookup by service and name")
	}
	if m.For(UseAdmin, "test.example.net") != nil || m.Assigned(UseAdmin, "test.example.net") {
		t.Fatal("a test certificate must never be used")
	}
	var none *Manager
	if none.For(UseAdmin, "x.y") != nil || none.Assigned(UseH3, "x.y") || none.NeedsHTTP() || none.List() != nil {
		t.Fatal("nil manager")
	}
	at := func(days int) {
		m.clock = func() time.Time { return now.Add(time.Duration(days)*24*time.Hour + time.Hour) }
	}
	at(29)
	if m.due(list[0]) {
		t.Fatal("45-day certificate renewed before two thirds")
	}
	at(30)
	if !m.due(list[0]) || m.due(list[1]) {
		t.Fatal("renewal at two thirds of the lifetime (45 days: day 30, 90 days: day 60)")
	}
	at(46)
	if m.For(UseAdmin, "box.example.org") != nil || m.List()[0].Status != "expired" {
		t.Fatal("expired certificate still handed out")
	}
	at(0)
	list[0].Domains = []string{"*.example.org", "example.org"}
	if !m.due(list[0]) {
		t.Fatal("other names need a new certificate")
	}
	if err := m.Renew("a"); err != nil {
		t.Fatal(err)
	}
}

func TestSaveKeepsSecretsApart(t *testing.T) {
	s := newMem()
	m := New(s)
	c := Cert{Domains: []string{"box.example.org"}, Challenge: "dns", Provider: "desec", Use: []string{UseAdmin}}
	if _, err := m.Save(c, ""); err == nil {
		t.Fatal("no token accepted")
	}
	c, err := m.Save(c, "tok-1")
	if err != nil || c.ID == "" {
		t.Fatal(err)
	}
	b, _ := json.Marshal(m.List())
	if strings.Contains(string(b)+s.m[listKey], "tok-1") || !m.List()[0].TokenSet || m.List()[0].Status != "pending" {
		t.Fatalf("token visible or not set: %s", b)
	}
	if _, err := m.Save(c, ""); err != nil {
		t.Fatalf("empty token keeps the stored one: %v", err)
	}
	c2 := c
	c2.Provider = "hetzner"
	if _, err := m.Save(c2, ""); err == nil {
		t.Fatal("the token of another provider was kept")
	}
	put(t, s, c.ID, false, time.Now(), time.Now().Add(90*24*time.Hour), "box.example.org")
	m.Reload()
	c.Staging = true
	if _, err := m.Save(c, ""); err == nil {
		t.Fatal("a real certificate would be replaced by a test one")
	}
	if err := m.Delete(c.ID); err != nil {
		t.Fatal(err)
	}
	if v, _ := s.GetSecret(pairKey + c.ID); v != "" || len(m.List()) != 0 {
		t.Fatal("key kept after delete")
	}
	if v, _ := s.GetSecret(tokenKey + c.ID); v != "" {
		t.Fatal("token kept after delete")
	}
}

// A failing CA: growing pauses that survive a restart, the old certificate stays.
func TestFailureBacksOff(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { n++; w.WriteHeader(http.StatusForbidden) }))
	defer srv.Close()
	s, now := newMem(), time.Now()
	b, _ := json.Marshal([]Cert{{ID: "a", Domains: []string{"box.example.org"}, Challenge: "http", Use: []string{UseAdmin}}})
	_ = s.SetSetting(listKey, string(b))
	put(t, s, "a", false, now.Add(-80*24*time.Hour), now.Add(10*24*time.Hour), "box.example.org")
	mk := func() *Manager {
		m := New(s)
		m.Directory, m.HTTPListen = srv.URL, "127.0.0.1:0"
		return m
	}
	m, ctx := mk(), context.Background()
	if !m.step(ctx) || m.step(ctx) {
		t.Fatal("one attempt, then a pause")
	}
	st := m.List()[0]
	if st.Status != "expiring" || st.Error == "" || st.NextTry.Sub(st.LastTry) != 5*time.Minute || m.For(UseAdmin, "box.example.org") == nil {
		t.Fatalf("%+v", st)
	}
	if err := m.Renew("a"); err == nil {
		t.Fatal("manual retry within a minute")
	}
	calls := n
	if m = mk(); m.step(ctx) || n != calls {
		t.Fatal("a restart must not repeat the order at once")
	}
	m.clock = func() time.Time { return now.Add(10 * time.Minute) }
	if !m.step(ctx) {
		t.Fatal("no second attempt")
	}
	if st = m.List()[0]; st.Fails != 2 || st.NextTry.Sub(st.LastTry) != 10*time.Minute {
		t.Fatalf("%+v", st)
	}
}

func TestHTTP01Handler(t *testing.T) {
	http01.Store("/.well-known/acme-challenge/x", "answer")
	defer http01.Delete("/.well-known/acme-challenge/x")
	h := HTTP01Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "site") }))
	for p, want := range map[string]string{"/.well-known/acme-challenge/x": "answer", "/": "site"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", p, nil))
		if rr.Body.String() != want {
			t.Fatalf("%s: %q", p, rr.Body)
		}
	}
}

// TestManagerPebble issues and renews with Pebble, Let's Encrypt's test CA.
// Manual: HY2_PEBBLE and HY2_PEBBLE_SRC as in internal/hy2.
func TestManagerPebble(t *testing.T) {
	bin, src := os.Getenv("HY2_PEBBLE"), os.Getenv("HY2_PEBBLE_SRC")
	if bin == "" || src == "" {
		t.Skip("manual: set HY2_PEBBLE and HY2_PEBBLE_SRC")
	}
	run := func(c *exec.Cmd) {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	}
	run(exec.Command(filepath.Join(bin, "pebble-challtestsrv"), "-defaultIPv4", "127.0.0.1", "-defaultIPv6", "", "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""))
	pb := exec.Command(filepath.Join(bin, "pebble"), "-config", "test/config/pebble-config.json", "-dnsserver", "127.0.0.1:8053")
	pb.Dir = src
	pb.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_AUTHZREUSE=0")
	run(pb)
	time.Sleep(2 * time.Second)
	ca, _ := os.ReadFile(filepath.Join(src, "test/certs/pebble.minica.pem"))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)

	// a deSEC look-alike in front of Pebble's DNS server: several values at once
	desec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			_, _ = io.WriteString(w, `[{"name":"example.com"}]`)
			return
		}
		var sets []struct {
			Subname string
			Records []string
		}
		_ = json.NewDecoder(r.Body).Decode(&sets)
		host := sets[0].Subname + ".example.com."
		post := func(p, body string) {
			resp, err := http.Post("http://127.0.0.1:8055"+p, "application/json", strings.NewReader(body))
			if err == nil {
				resp.Body.Close()
			}
		}
		post("/clear-txt", `{"host":"`+host+`"}`)
		for _, v := range sets[0].Records {
			post("/set-txt", `{"host":"`+host+`","value":`+v+`}`)
		}
	}))
	defer desec.Close()
	resp, err := http.Post("http://127.0.0.1:8055/set-cname", "application/json", strings.NewReader(`{"host":"_acme-challenge.vpn.example.net.","target":"_acme-challenge.alias.example.com."}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	s := newMem()
	m := New(s)
	m.Directory, m.HTTPListen, m.APIBase, m.Wait = "https://127.0.0.1:14000/dir", "127.0.0.1:5002", desec.URL, -1
	m.HTTPClient = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	changed := 0
	m.OnChange = func() { changed++ }
	for _, c := range []Cert{
		{Domains: []string{"example.com", "*.example.com"}, Challenge: "dns", Provider: "desec", Use: []string{UseAdmin}},
		{Domains: []string{"vpn.example.net"}, Challenge: "dns", Provider: "desec", Alias: "alias.example.com", Use: []string{UseH3}},
		{Domains: []string{"web.example.net", "www.example.net"}, Challenge: "http", Use: []string{UseObfs}},
	} {
		if _, err := m.Save(c, "tok"); err != nil {
			t.Fatal(err)
		}
	}
	for m.step(context.Background()) {
	}
	for _, st := range m.List() {
		if st.Status != "valid" {
			t.Fatalf("%v: %s %s", st.Domains, st.Status, st.Error)
		}
		t.Logf("%v: %s until %s, renewal from %s", st.Domains, st.Issuer, st.NotAfter.Format(time.DateOnly), st.RenewAt.Format(time.DateOnly))
	}
	if changed != 3 || m.For(UseAdmin, "box.example.com") == nil || m.For(UseH3, "vpn.example.net") == nil || m.For(UseObfs, "www.example.net") == nil {
		t.Fatal("certificates not handed out", changed)
	}
	// two thirds later: renewed by itself, with a new key
	old := m.For(UseAdmin, "box.example.com")
	real := time.Now
	end := m.List()[0].RenewAt.Add(time.Minute)
	m.clock = func() time.Time { return end }
	if !m.step(context.Background()) {
		t.Fatal("not renewed")
	}
	m.clock = real
	if now := m.For(UseAdmin, "box.example.com"); now == nil || now == old || m.List()[0].Error != "" {
		t.Fatalf("renewal: %+v", m.List()[0])
	}
}
