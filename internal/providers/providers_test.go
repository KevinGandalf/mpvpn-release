package providers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/wgquick"
)

const testServerPub = "m0tej5P6pYfBivkJc8yRV4KqQXmM81AChLlzlsOSjSs="

func nordMock(t *testing.T) *httptest.Server {
	priv, _ := NewKey()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/servers/countries", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"id":81,"name":"Germany","code":"DE","cities":[{"id":2181458,"name":"Berlin","serverCount":32},{"id":2215709,"name":"Frankfurt","serverCount":225}]}]`))
	})
	mux.HandleFunc("/v1/servers/recommendations", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		tech := q.Get("filters[servers_technologies][identifier]")
		if q.Get("filters[country_id]") != "81" || (tech != "wireguard_udp" && tech != "openvpn_udp" && tech != "openvpn_tcp") {
			http.Error(w, "bad filter", 400)
			return
		}
		city := q.Get("filters[country_city_id]")
		srv := func(n, ip string, load int, cid int, cname string) string {
			return `{"name":"Germany #` + n + `","hostname":"de` + n + `.nordvpn.com","station":"` + ip + `","load":` + itoa(load) + `,"status":"online",
				"locations":[{"country":{"code":"DE","city":{"id":` + itoa(cid) + `,"name":"` + cname + `"}}}],
				"technologies":[{"identifier":"` + tech + `","metadata":[{"name":"public_key","value":"` + testServerPub + `"}]}]}`
		}
		list := []string{srv("1680", "192.0.2.10", 30, 2181458, "Berlin"), srv("1562", "192.0.2.11", 7, 2181458, "Berlin")}
		if city == "" {
			list = append(list, srv("678", "192.0.2.12", 12, 2215709, "Frankfurt"))
		}
		_, _ = w.Write([]byte("[" + strings.Join(list, ",") + "]"))
	})
	mux.HandleFunc("/v1/users/services/credentials", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "token" || p != "good-token" {
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"nordlynx_private_key": priv, "username": "svc-user", "password": "svc-pass"})
	})
	mux.HandleFunc("/ovpn/", func(w http.ResponseWriter, r *http.Request) {
		// /ovpn/ovpn_udp/servers/de1562.nordvpn.com.udp.ovpn
		f := strings.Split(r.URL.Path, "/")
		host := strings.TrimSuffix(strings.TrimSuffix(f[len(f)-1], ".ovpn"), ".udp")
		host = strings.TrimSuffix(host, ".tcp")
		kind := strings.TrimPrefix(f[2], "ovpn_")
		_, _ = w.Write([]byte(testOVPN(t, host, kind)))
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestNordVPN(t *testing.T) {
	srv := nordMock(t)
	NordAPI, NordOVPN = srv.URL, srv.URL+"/ovpn"
	n := &nord{}
	ctx := context.Background()
	locs, err := n.Locations(ctx)
	if err != nil || len(locs) != 1 || locs[0].Code != "DE" || len(locs[0].Cities) != 2 || locs[0].Cities[0].Name != "Berlin" {
		t.Fatalf("%v %+v", err, locs)
	}
	ss, err := n.Servers(ctx, "de", "2181458", ProtoWireGuard, 5)
	if err != nil || len(ss) != 2 || ss[0].Host != "de1562.nordvpn.com" || ss[0].Load != 7 || ss[0].City != "Berlin" {
		t.Fatalf("servers by load: %v %+v", err, ss)
	}
	if _, err := n.CheckAccount(ctx, Account{"token": "bad"}); err != ErrAuth {
		t.Fatal("bad token accepted")
	}
	conf, err := n.Config(ctx, Account{"token": "good-token"}, ss[0], "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Address = 10.5.0.2/32", "PublicKey = " + testServerPub, "Endpoint = 192.0.2.11:51820", "DNS = 103.86.96.100"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q:\n%s", want, conf)
		}
	}
	if _, err := wgquick.Parse(conf); err != nil {
		t.Fatalf("not a valid wg-quick profile: %v", err)
	}
	// a refresh only knows the host: the public key is looked up again
	if _, err := n.Config(ctx, Account{"token": "good-token"}, Server{Host: "de1680.nordvpn.com", Country: "DE", CityID: "2181458"}, ""); err != nil {
		t.Fatal(err)
	}
}

// piaMock: token endpoint, server list and addKey with TLS for a CN
// signed by a test CA.
type piaMock struct {
	token, list, addKey *httptest.Server
	mu                  sync.Mutex
	keys                map[string]string // pubkey → peer IP
	tokens              int
}

func newPIAMock(t *testing.T) *piaMock {
	m := &piaMock{keys: map[string]string{}}
	m.token = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Method != http.MethodPost || r.Form.Get("username") != "p1234567" || r.Form.Get("password") != "pw" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"message":"Login failed!"}`))
			return
		}
		m.mu.Lock()
		m.tokens++
		m.mu.Unlock()
		_, _ = w.Write([]byte(`{"token":"tok-123"}`))
	}))
	// CA + server certificate for CN "Server-12585-4a"
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "PIA test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Server-12585-4a"}, DNSNames: []string{"Server-12585-4a"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTpl, ca, &srvKey.PublicKey, caKey)
	m.addKey = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/addKey" || q.Get("pt") != "tok-123" {
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ERROR", "message": "bad token"})
			return
		}
		pub := q.Get("pubkey")
		m.mu.Lock()
		ip, ok := m.keys[pub]
		if !ok {
			ip = "10.13.0." + itoa(2+len(m.keys))
			m.keys[pub] = ip
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "OK", "server_key": testServerPub, "server_port": 1337, "server_ip": "194.5.49.133", "peer_ip": ip, "dns_servers": []string{"10.0.0.243", "10.0.0.242"}})
	}))
	m.addKey.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}}}
	m.addKey.StartTLS()
	host, port, _ := net.SplitHostPort(m.addKey.Listener.Addr().String())
	m.list = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"groups":{},"regions":[{"id":"de_berlin","name":"DE Berlin","country":"DE","servers":{"wg":[{"ip":"` + host + `","cn":"Server-12585-4a"}]}},` +
			`{"id":"de_frankfurt","name":"DE Frankfurt","country":"DE","servers":{"wg":[{"ip":"` + host + `","cn":"Server-99-4a"}]}},` +
			`{"id":"nl","name":"NL Amsterdam","country":"NL","offline":true,"servers":{"wg":[{"ip":"1.2.3.4","cn":"x"}]}}]}` + "\nSIGNATURE\n"))
	}))
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	oldT, oldL, oldP, oldR := PIATokenURL, PIAServerURL, piaAddKeyPort, piaRoots
	PIATokenURL, PIAServerURL, piaAddKeyPort, piaRoots = m.token.URL, m.list.URL, port, func() *x509.CertPool { return pool }
	t.Cleanup(func() {
		PIATokenURL, PIAServerURL, piaAddKeyPort, piaRoots = oldT, oldL, oldP, oldR
		m.token.Close()
		m.list.Close()
		m.addKey.Close()
	})
	return m
}

func TestPIA(t *testing.T) {
	newPIAMock(t)
	p := &pia{}
	ctx := context.Background()
	locs, err := p.Locations(ctx)
	if err != nil || len(locs) != 1 || locs[0].Code != "DE" || len(locs[0].Cities) != 2 || locs[0].Cities[0].Name != "Berlin" {
		t.Fatalf("offline regions must be left out: %v %+v", err, locs)
	}
	ss, err := p.Servers(ctx, "DE", "de_berlin", ProtoWireGuard, 0)
	if err != nil || len(ss) != 1 || ss[0].Host != "Server-12585-4a" {
		t.Fatalf("%v %+v", err, ss)
	}
	if _, err := p.CheckAccount(ctx, Account{"username": "p1234567", "password": "nope"}); err != ErrAuth {
		t.Fatalf("bad password: %v", err)
	}
	acct := Account{"username": "p1234567", "password": "pw"}
	conf, err := p.Config(ctx, acct, ss[0], "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Address = 10.13.0.2/32", "PublicKey = " + testServerPub, ":1337", "DNS = 10.0.0.243\n"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q:\n%s", want, conf)
		}
	}
	// the same key again: same peer address (renewal keeps the profile)
	again, err := p.Config(ctx, acct, ss[0], PrivateKeyOf(conf))
	if err != nil || norm(again) != norm(conf) {
		t.Fatalf("renewal changed the profile: %v\n%s", err, again)
	}
	// wrong CN: the TLS check must fail
	bad := ss[0]
	bad.Host = "Server-99-4a"
	if _, err := p.Config(ctx, acct, bad, ""); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("addKey with the wrong server name: %v", err)
	}
}

// memStore is the admin database for the manager.
type memStore struct {
	mu      sync.Mutex
	set     map[string]string
	secrets map[string]string
	ups     []store.UplinkRow
}

func (s *memStore) GetSetting(k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.set[k], nil
}
func (s *memStore) SetSetting(k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.set[k] = v
	return nil
}
func (s *memStore) GetSecret(k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.secrets[k], nil
}
func (s *memStore) SetSecret(k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets[k] = v
	return nil
}
func (s *memStore) ListUplinks() ([]store.UplinkRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]store.UplinkRow(nil), s.ups...), nil
}
func (s *memStore) CreateUplink(u *store.UplinkRow) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u.ID = int64(len(s.ups) + 1)
	s.ups = append(s.ups, *u)
	return u.ID, nil
}
func (s *memStore) UpdateUplink(u *store.UplinkRow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.ups {
		if s.ups[i].Name == u.Name {
			s.ups[i] = *u
		}
	}
	return nil
}
func (s *memStore) LogAudit(_, _, _, _ string) error { return nil }

func TestManager(t *testing.T) {
	m := newPIAMock(t)
	srv := nordMock(t)
	NordAPI, NordOVPN = srv.URL, srv.URL+"/ovpn"
	db := &memStore{set: map[string]string{}, secrets: map[string]string{}}
	changes := make(chan struct{}, 10)
	health := map[string]bool{}
	var hmu sync.Mutex
	mgr := NewManager(db, func() { changes <- struct{}{} }, func(n string) (bool, bool) { hmu.Lock(); defer hmu.Unlock(); h, ok := health[n]; return h, ok })
	ctx := context.Background()
	if _, err := mgr.Create(ctx, "pia", CreateRequest{Country: "DE", City: "de_berlin"}); err == nil {
		t.Fatal("create without login")
	}
	if err := mgr.SetAccount(ctx, "pia", Account{"username": "p1234567", "password": "wrong"}); err != ErrAuth {
		t.Fatalf("wrong login stored: %v", err)
	}
	if err := mgr.SetAccount(ctx, "pia", Account{"username": "p1234567", "password": "pw"}); err != nil {
		t.Fatal(err)
	}
	if db.secrets["provider_pia_password"] != "pw" {
		t.Fatal("password not in the encrypted store")
	}
	res, err := mgr.Create(ctx, "pia", CreateRequest{Country: "DE", City: "de_berlin", Count: 1})
	if err != nil || len(res) != 1 || res[0].Uplink != "pia-server-12585-4a" || res[0].Error != "" {
		t.Fatalf("%v %+v", err, res)
	}
	<-changes
	if len(db.ups) != 1 || db.ups[0].LocalIP != "10.13.0.2" {
		t.Fatalf("uplink %+v", db.ups)
	}
	ms := mgr.List()
	if len(ms) != 1 || ms[0].RefreshHours != 12 || ms[0].Server != "Server-12585-4a" {
		t.Fatalf("managed %+v", ms)
	}
	// NordVPN next to it, no renewal
	_ = mgr.SetAccount(ctx, "nordvpn", Account{"token": "good-token"})
	res, err = mgr.Create(ctx, "nordvpn", CreateRequest{Country: "DE", City: "2181458", Count: 2})
	if err != nil || len(res) != 2 || res[0].Uplink != "nord-de1562" || res[1].Uplink != "nord-de1680" {
		t.Fatalf("%v %+v", err, res)
	}
	<-changes
	for _, x := range mgr.List() {
		if x.Provider == "nordvpn" && x.RefreshHours != 0 {
			t.Fatal("NordVPN keys do not expire – no renewal")
		}
	}
	// renewal: same key, same profile → no change, token fetched again
	m.mu.Lock()
	before := m.tokens
	m.mu.Unlock()
	changed, err := mgr.Refresh(ctx, "pia-server-12585-4a")
	if err != nil || changed {
		t.Fatalf("refresh: changed=%v %v", changed, err)
	}
	m.mu.Lock()
	if m.tokens != before+1 {
		t.Fatal("refresh did not log in again")
	}
	// the server forgot the key: a new peer address → profile updated
	m.keys = map[string]string{"other": "x"}
	m.mu.Unlock()
	changed, err = mgr.Refresh(ctx, "pia-server-12585-4a")
	if err != nil || !changed || !strings.Contains(db.ups[0].Conf, "10.13.0.3/32") || db.ups[0].LocalIP != "10.13.0.3" {
		t.Fatalf("refresh after a lost key: %v %v %s", changed, err, db.ups[0].Conf)
	}
	<-changes
	// background: down twice → renewed; due by time → renewed
	hmu.Lock()
	health["pia-server-12585-4a"] = false
	hmu.Unlock()
	ms = mgr.List()
	ms[0].LastAttempt = time.Now().Add(-time.Hour)
	_ = mgr.saveLocked(ms)
	m.mu.Lock()
	before = m.tokens
	m.mu.Unlock()
	mgr.tick(ctx) // 1st down
	mgr.tick(ctx) // 2nd down → renew
	m.mu.Lock()
	if m.tokens != before+1 {
		t.Fatalf("down uplink not renewed (%d logins)", m.tokens-before)
	}
	m.mu.Unlock()
	if err := mgr.SetRefresh("pia-server-12585-4a", 2); err != nil || mgr.List()[0].RefreshHours != 2 {
		t.Fatal("refresh period not stored")
	}
	if mgr.SetRefresh("nope", 1) == nil {
		t.Fatal("unknown uplink")
	}
	mgr.ClearAccount("pia")
	if _, ok := mgr.Account("pia"); ok {
		t.Fatal("account not cleared")
	}
	mgr.Forget("nord-de1562")
	if len(mgr.List()) != 2 {
		t.Fatal("forget")
	}
}

func TestKeys(t *testing.T) {
	k, _ := NewKey()
	p, err := PublicKey(k)
	if err != nil || len(p) != 44 {
		t.Fatal(err)
	}
	if PrivateKeyOf("[Interface]\nPrivateKey = "+k+"\n") != k {
		t.Fatal("PrivateKeyOf")
	}
}
