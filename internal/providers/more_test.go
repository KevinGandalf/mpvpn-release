package providers

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	"github.com/KevinGandalf/mpvpn-Full/internal/openvpn"
	"github.com/KevinGandalf/mpvpn-Full/internal/wgquick"
)

// testOVPN is a provider-style OpenVPN profile (auth-user-pass, inline CA
// and tls-auth) for host.
func testOVPN(t *testing.T, host, kind string) string {
	ca, err := os.ReadFile("../openvpn/testdata/ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	ta, err := os.ReadFile("../openvpn/testdata/static-key.txt")
	if err != nil {
		t.Fatal(err)
	}
	port := "1194"
	if kind == "tcp" {
		port = "443"
	}
	return "client\ndev tun\nproto " + kind + "\nremote " + host + " " + port + "\nremote-cert-tls server\nauth-user-pass\ncipher AES-256-CBC\nauth SHA512\n<ca>\n" +
		string(ca) + "</ca>\nkey-direction 1\n<tls-auth>\n" + string(ta) + "</tls-auth>\n"
}

func checkOVPN(t *testing.T, conf, user string) {
	t.Helper()
	c, err := openvpn.Parse(conf)
	if err != nil {
		t.Fatalf("not a usable OpenVPN profile: %v\n%s", err, conf)
	}
	if c.Username != user {
		t.Fatalf("credentials not inline: %q", c.Username)
	}
}

func TestNordOpenVPN(t *testing.T) {
	srv := nordMock(t)
	NordAPI, NordOVPN = srv.URL, srv.URL+"/ovpn"
	n := &nord{}
	ctx := context.Background()
	for _, proto := range []string{ProtoOpenVPNUDP, ProtoOpenVPNTCP} {
		ss, err := n.Servers(ctx, "DE", "2181458", proto, 5)
		if err != nil || len(ss) != 2 {
			t.Fatalf("%s servers: %v %+v", proto, err, ss)
		}
		conf, err := n.Config(ctx, Account{"token": "good-token"}, ss[0], "")
		if err != nil {
			t.Fatal(err)
		}
		checkOVPN(t, conf, "svc-user")
		if !strings.Contains(conf, "remote de1562.nordvpn.com") || !strings.Contains(conf, "proto "+strings.TrimPrefix(proto, "openvpn_")) {
			t.Fatalf("%s: wrong profile\n%s", proto, conf)
		}
	}
	if _, err := n.Config(ctx, Account{"token": "bad"}, Server{Host: "de1562.nordvpn.com", Proto: ProtoOpenVPNUDP}, ""); err != ErrAuth {
		t.Fatalf("bad token: %v", err)
	}
}

// keyMock is a provider API that registers keys per account (Mullvad,
// IVPN, AzireVPN) and counts registrations.
type keyMock struct {
	mu   sync.Mutex
	keys map[string]string
}

func (k *keyMock) add(pub string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if ip, ok := k.keys[pub]; ok {
		return ip
	}
	ip := "10.66." + itoa(len(k.keys)) + ".9"
	k.keys[pub] = ip
	return ip
}

func (k *keyMock) count() int { k.mu.Lock(); defer k.mu.Unlock(); return len(k.keys) }

func mullvadMock(t *testing.T) *keyMock {
	k := &keyMock{keys: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/relays", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"hostname":"de-fra-wg-001","country_code":"de","country_name":"Germany","city_code":"fra","city_name":"Frankfurt","active":true,"owned":false,"ipv4_addr_in":"192.0.2.20","pubkey":"` + testServerPub + `","multihop_port":3101,"socks_name":"de-fra-wg-001-socks5.relays.mullvad.net","socks_port":1080},{"hostname":"de-fra-wg-002","country_code":"de","country_name":"Germany","city_code":"fra","city_name":"Frankfurt","active":true,"owned":false,"ipv4_addr_in":"192.0.2.21","pubkey":"` + testServerPub + `","multihop_port":3102,"socks_name":"de-fra-wg-002-socks5.relays.mullvad.net","socks_port":1080},{"hostname":"de-ber-wg-001","country_code":"de","country_name":"Germany","city_code":"ber","city_name":"Berlin","active":true,"owned":false,"ipv4_addr_in":"192.0.2.22","pubkey":"` + testServerPub + `","multihop_port":3103,"socks_name":"de-ber-wg-001-socks5.relays.mullvad.net","socks_port":1080},{"hostname":"se-sto-wg-001","country_code":"se","country_name":"Sweden","city_code":"sto","city_name":"Stockholm","active":true,"owned":false,"ipv4_addr_in":"192.0.2.30","pubkey":"` + testServerPub + `","multihop_port":3201,"socks_name":"se-sto-wg-001-socks5.relays.mullvad.net","socks_port":1080},{"hostname":"se-sto-wg-002","country_code":"se","country_name":"Sweden","city_code":"sto","city_name":"Stockholm","active":true,"owned":true,"ipv4_addr_in":"192.0.2.31","pubkey":"` + testServerPub + `","multihop_port":3202,"socks_name":"se-sto-wg-002-socks5.relays.mullvad.net","socks_port":1080},{"hostname":"de-emp-wg-001","country_code":"de","country_name":"Germany","city_code":"emp","city_name":"Empty","active":false,"owned":false,"ipv4_addr_in":"192.0.2.99","pubkey":"` + testServerPub + `","multihop_port":3999,"socks_name":"de-emp-wg-001-socks5.relays.mullvad.net","socks_port":1080}]`))
	})
	mux.HandleFunc("/wg", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("account") != "1234567890123456" {
			w.WriteHeader(400)
			_, _ = w.Write([]byte("Account does not exist"))
			return
		}
		if _, err := PublicKey("x"); err == nil || r.Form.Get("pubkey") == "" {
			t.Error("no pubkey")
		}
		_, _ = w.Write([]byte(k.add(r.Form.Get("pubkey")) + "/32,fc00:bbbb:bbbb:bb01::1:2/128\n"))
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	MullvadRelays, MullvadWG = s.URL+"/relays", s.URL+"/wg"
	return k
}

func TestMullvad(t *testing.T) {
	mullvadAllowedForTest(t)
	k := mullvadMock(t)
	m := &mullvad{}
	ctx := context.Background()
	locs, err := m.Locations(ctx)
	if err != nil || len(locs) != 2 || locs[0].Code != "DE" || len(locs[0].Cities) != 2 {
		t.Fatalf("inactive relays must be left out: %v %+v", err, locs)
	}
	ss, err := m.Servers(ctx, "DE", "fra", ProtoWireGuard, 0)
	if err != nil || len(ss) != 2 || ss[0].IP != "192.0.2.20" {
		t.Fatalf("%v %+v", err, ss)
	}
	if _, err := m.CheckAccount(ctx, Account{"account": "1234"}); err == nil {
		t.Fatal("short account number accepted")
	}
	if _, err := m.CheckAccount(ctx, Account{"account": "9999999999999999"}); err != ErrAuth {
		t.Fatalf("unknown account: %v", err)
	}
	a, err := m.CheckAccount(ctx, Account{"account": "1234 5678 9012 3456"})
	if err != nil || a["account"] != "1234567890123456" || a["_wgkey"] == "" || a["_addr"] != "10.66.0.9" {
		t.Fatalf("%v %+v", err, a)
	}
	conf, err := m.Config(ctx, a, ss[0], "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Address = 10.66.0.9/32", "DNS = 10.64.0.1", "Endpoint = 192.0.2.20:51820", "PrivateKey = " + a["_wgkey"]} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q\n%s", want, conf)
		}
	}
	if _, err := wgquick.Parse(conf); err != nil {
		t.Fatal(err)
	}
	// renewal knows only the host: looked up again, no new key
	if _, err := m.Config(ctx, a, Server{Host: "de-ber-wg-001", Country: "DE", CityID: "ber"}, ""); err != nil || k.count() != 1 {
		t.Fatalf("refresh: %v, %d keys", err, k.count())
	}
	// own servers first
	if sto, _ := m.Servers(ctx, "SE", "sto", ProtoWireGuard, 0); sto[0].Host != "se-sto-wg-002" {
		t.Fatalf("owned relay not first: %+v", sto)
	}
	// multihop: in at Stockholm (the owned relay), out at Frankfurt 001 via its multihop port
	mh, err := m.Config(ctx, a, Server{Host: "de-fra-wg-001", Entry: "se-sto"}, "")
	if err != nil || !strings.Contains(mh, "Endpoint = 192.0.2.31:3101") {
		t.Fatalf("multihop: %v\n%s", err, mh)
	}
	if _, err := m.Config(ctx, a, Server{Host: "de-fra-wg-001", Entry: "xx"}, ""); err == nil {
		t.Fatal("entry place without relays accepted")
	}
	if mh, _ := m.Config(ctx, a, Server{Host: "de-fra-wg-001", Entry: "de-fra"}, ""); !strings.Contains(mh, "192.0.2.21:3101") {
		t.Fatalf("the exit relay itself must not be the entry:\n%s", mh)
	}
	ss, err = SOCKSRelays(ctx, "se", "sto")
	if err != nil || len(ss) != 2 || ss[0].Host != "se-sto-wg-001-socks5.relays.mullvad.net:1080" {
		t.Fatalf("socks: %v %+v", err, ss)
	}
}

func TestAzireVPN(t *testing.T) {
	k := &keyMock{keys: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/v3/locations", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"success","locations":[{"name":"de-ber","city":"Berlin","country":"Germany","iso":"de","pool":"de-ber.azirevpn.net","pubkey":"` + testServerPub + `"},{"name":"de-fra","city":"Frankfurt","country":"Germany","iso":"de","pool":"de-fra.azirevpn.net","pubkey":"` + testServerPub + `"},{"name":"se-sto","city":"Stockholm","country":"Sweden","iso":"se","pool":"se-sto.azirevpn.net","pubkey":"` + testServerPub + `"}]}`))
	})
	mux.HandleFunc("/v3/tokens", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b["username"] != "azu" || b["password"] != "pw" {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"status":"error","message":"Invalid credentials"}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"key":"tok-az"}}`))
	})
	mux.HandleFunc("/v3/ips", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		if r.Header.Get("Authorization") != "Bearer tok-az" {
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"ipv4_address":"` + k.add(b["key"]) + `/32","ipv6_address":"2a0e::1/128","dns":["91.231.153.2","2a0e:1c80::1","192.211.0.2"]}}`))
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	AzireAPI = s.URL + "/v3"
	z := &azire{}
	ctx := context.Background()
	locs, err := z.Locations(ctx)
	if err != nil || len(locs) != 2 || locs[0].Name != "Germany" || len(locs[0].Cities) != 2 {
		t.Fatalf("%v %+v", err, locs)
	}
	ss, err := z.Servers(ctx, "DE", "de-fra", ProtoWireGuard, 0)
	if err != nil || len(ss) != 1 || ss[0].Host != "de-fra.azirevpn.net" {
		t.Fatalf("%v %+v", err, ss)
	}
	if _, err := z.CheckAccount(ctx, Account{"username": "azu", "password": "no"}); err != ErrAuth {
		t.Fatalf("bad password: %v", err)
	}
	a, err := z.CheckAccount(ctx, Account{"username": "azu", "password": "pw"})
	if err != nil || a["_addr"] != "10.66.0.9" || a["_dns"] != "91.231.153.2,192.211.0.2" {
		t.Fatalf("%v %+v", err, a)
	}
	conf, err := z.Config(ctx, a, ss[0], "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Address = 10.66.0.9/32", "DNS = 91.231.153.2, 192.211.0.2", "Endpoint = de-fra.azirevpn.net:51820"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q\n%s", want, conf)
		}
	}
}

func TestIVPN(t *testing.T) {
	k := &keyMock{keys: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/servers.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"wireguard":[{"gateway":"de.wg.ivpn.net","country_code":"DE","country":"Germany","city":"Frankfurt","hosts":[{"hostname":"de1.wg.ivpn.net","host":"192.0.2.30","public_key":"` + testServerPub + `","load":40.2},{"hostname":"de2.wg.ivpn.net","host":"192.0.2.31","public_key":"` + testServerPub + `","load":3.6}]},{"gateway":"de2.wg.ivpn.net","country_code":"DE","country":"Germany","city":"Frankfurt","hosts":[{"hostname":"de3.wg.ivpn.net","host":"192.0.2.32","public_key":"` + testServerPub + `","load":10}]},{"gateway":"us-ny.wg.ivpn.net","country_code":"US","country":"United States","city":"New York, NY","hosts":[{"hostname":"us-ny1.wg.ivpn.net","host":"192.0.2.33","public_key":"` + testServerPub + `","load":1}]}],"openvpn":[]}`))
	})
	mux.HandleFunc("/session/new", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		switch b["username"] {
		case "i-AAAA-BBBB-CCCC":
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "token": "sess", "wireguard": map[string]any{"status": 200, "ip_address": k.add(b["wg_public_key"].(string))}})
		case "i-FULL-FULL-FULL":
			_, _ = w.Write([]byte(`{"status":602,"message":"Too many sessions"}`))
		default:
			_, _ = w.Write([]byte(`{"status":401,"message":"The provided Account ID is not valid"}`))
		}
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	IVPNServers, IVPNSession = s.URL+"/servers.json", s.URL+"/session/new"
	v := &ivpn{}
	ctx := context.Background()
	locs, err := v.Locations(ctx)
	if err != nil || len(locs) != 2 || locs[0].Code != "DE" || len(locs[0].Cities) != 1 || locs[0].Cities[0].Servers != 3 || locs[1].Cities[0].ID != "new-york-ny" {
		t.Fatalf("%v %+v", err, locs)
	}
	ss, err := v.Servers(ctx, "DE", "frankfurt", ProtoWireGuard, 0)
	if err != nil || len(ss) != 3 || ss[0].Host != "de2.wg.ivpn.net" || ss[0].Load != 4 {
		t.Fatalf("by load: %v %+v", err, ss)
	}
	if _, err := v.CheckAccount(ctx, Account{"account": "hello"}); err == nil {
		t.Fatal("bad account ID format accepted")
	}
	if _, err := v.CheckAccount(ctx, Account{"account": "i-XXXX-YYYY-ZZZZ"}); err != ErrAuth {
		t.Fatalf("unknown account: %v", err)
	}
	if _, err := v.CheckAccount(ctx, Account{"account": "i-FULL-FULL-FULL"}); err == nil || !strings.Contains(err.Error(), "too many devices") {
		t.Fatalf("session limit: %v", err)
	}
	a, err := v.CheckAccount(ctx, Account{"account": "i-AAAA-BBBB-CCCC"})
	if err != nil || a["_addr"] == "" {
		t.Fatal(err)
	}
	conf, err := v.Config(ctx, a, ss[0], "")
	if err != nil || !strings.Contains(conf, "Endpoint = 192.0.2.31:2049") || !strings.Contains(conf, "DNS = 172.16.0.1") {
		t.Fatalf("%v\n%s", err, conf)
	}
}

func surfsharkMock(t *testing.T) {
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	for _, h := range []string{"de-fra.prod.surfshark.com", "de-ber.prod.surfshark.com"} {
		for _, kind := range []string{"udp", "tcp"} {
			f, _ := zw.Create(h + "_" + kind + ".ovpn")
			_, _ = f.Write([]byte(testOVPN(t, h, kind)))
		}
	}
	_ = zw.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/clusters", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"country":"Germany","countryCode":"DE","location":"Frankfurt am Main","load":40,"connectionName":"de-fra.prod.surfshark.com","pubKey":"` + testServerPub + `"},` +
			`{"country":"Germany","countryCode":"DE","location":"Berlin","load":12,"connectionName":"de-ber.prod.surfshark.com","pubKey":"` + testServerPub + `"},` +
			`{"country":"Germany","countryCode":"DE","location":"Berlin","load":5,"connectionName":"de-ber-nowg.prod.surfshark.com","pubKey":""}]`))
	})
	mux.HandleFunc("/configurations", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zbuf.Bytes())
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	SurfsharkClusters, SurfsharkOVPN = s.URL+"/clusters", s.URL+"/configurations"
}

func TestSurfshark(t *testing.T) {
	surfsharkMock(t)
	p := &surfshark{}
	ctx := context.Background()
	locs, err := p.Locations(ctx)
	if err != nil || len(locs) != 1 || len(locs[0].Cities) != 2 || locs[0].Cities[0].ID != "berlin" || locs[0].Cities[1].ID != "frankfurt-am-main" {
		t.Fatalf("%v %+v", err, locs)
	}
	wg, err := p.Servers(ctx, "DE", "berlin", ProtoWireGuard, 0)
	if err != nil || len(wg) != 1 {
		t.Fatalf("WireGuard needs a server key: %v %+v", err, wg)
	}
	ov, err := p.Servers(ctx, "DE", "berlin", ProtoOpenVPNUDP, 0)
	if err != nil || len(ov) != 2 || ov[0].Load != 5 {
		t.Fatalf("OpenVPN, by load: %v %+v", err, ov)
	}
	// account checks: format only (Surfshark has no API for it)
	for _, bad := range []Account{{}, {"private_key": "nope"}, {"username": "u"}, {"username": "u", "password": "p", "ikev2_ca": "garbage"}} {
		if _, err := p.CheckAccount(ctx, bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	priv, _ := NewKey()
	onlyKey, err := p.CheckAccount(ctx, Account{"private_key": priv})
	if err != nil {
		t.Fatal(err)
	}
	conf, err := p.Config(ctx, onlyKey, wg[0], "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PrivateKey = " + priv, "Address = 10.14.0.2/16", "Endpoint = de-ber.prod.surfshark.com:51820", "DNS = 162.252.172.57"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q\n%s", want, conf)
		}
	}
	if _, err := p.Config(ctx, onlyKey, Server{Host: "de-fra.prod.surfshark.com", Proto: ProtoOpenVPNTCP}, ""); err == nil || !strings.Contains(err.Error(), "service credentials") {
		t.Fatalf("OpenVPN without credentials: %v", err)
	}
	full := Account{"private_key": priv, "username": "svcuser", "password": "svcpass"}
	for _, proto := range []string{ProtoOpenVPNUDP, ProtoOpenVPNTCP} {
		conf, err := p.Config(ctx, full, Server{Host: "de-fra.prod.surfshark.com", Proto: proto}, "")
		if err != nil {
			t.Fatal(err)
		}
		checkOVPN(t, conf, "svcuser")
	}
	if _, err := p.Config(ctx, full, Server{Host: "xx-nope.prod.surfshark.com", Proto: ProtoOpenVPNUDP}, ""); err == nil {
		t.Fatal("unknown host")
	}
	// IKEv2 with the system roots, then with a pasted CA
	conf, err = p.Config(ctx, full, Server{Host: "de-fra.prod.surfshark.com", Proto: ProtoIPsec}, "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := ikev2conf.Parse(conf)
	if err != nil || c.Username != "svcuser" || !strings.Contains(conf, "RemoteID = de-fra.prod.surfshark.com") || !strings.Contains(conf, "CA = system") {
		t.Fatalf("%v\n%s", err, conf)
	}
	ca, _ := os.ReadFile("../openvpn/testdata/ca.crt")
	full["ikev2_ca"] = string(ca)
	if _, err := p.CheckAccount(ctx, full); err != nil {
		t.Fatal(err)
	}
	conf, err = p.Config(ctx, full, Server{Host: "de-fra.prod.surfshark.com", Proto: ProtoIPsec}, "")
	if err != nil || !strings.Contains(conf, "BEGIN CERTIFICATE") || strings.Contains(conf, "CA = system") {
		t.Fatalf("pasted CA: %v\n%s", err, conf)
	}
}

// TestManagerSharedKey: Mullvad registers one key for the account; every
// uplink uses it, no new device per uplink; another account gets its own.
func TestManagerSharedKey(t *testing.T) {
	mullvadAllowedForTest(t)
	k := mullvadMock(t)
	surfsharkMock(t)
	All["mullvad"].(*mullvad).list = cache{}
	All["surfshark"].(*surfshark).list = cache{}
	All["surfshark"].(*surfshark).ovpn = cache{}
	db := &memStore{set: map[string]string{}, secrets: map[string]string{}}
	mgr := NewManager(db, nil, func(string) (bool, bool) { return true, true })
	ctx := context.Background()
	if err := mgr.SetAccount(ctx, "mullvad", Account{"account": "1234567890123456"}); err != nil {
		t.Fatal(err)
	}
	if db.secrets["provider_mullvad__wgkey"] == "" || k.count() != 1 {
		t.Fatalf("account key not stored (%d keys)", k.count())
	}
	// storing the same login again: no second device
	if err := mgr.SetAccount(ctx, "mullvad", Account{"account": "1234567890123456"}); err != nil || k.count() != 1 {
		t.Fatalf("same login registered again: %v %d", err, k.count())
	}
	res, err := mgr.Create(ctx, "mullvad", CreateRequest{Country: "DE", Count: 3})
	if err != nil || len(res) != 3 || res[0].Uplink != "mullvad-de-fra-wg-001" {
		t.Fatalf("%v %+v", err, res)
	}
	key := db.secrets["provider_mullvad__wgkey"]
	for _, u := range db.ups {
		if PrivateKeyOf(u.Conf) != key || u.LocalIP != "10.66.0.9" {
			t.Fatalf("uplink %s does not use the account key", u.Name)
		}
	}
	if k.count() != 1 {
		t.Fatalf("%d keys registered for 3 uplinks", k.count())
	}
	if _, err := mgr.Create(ctx, "mullvad", CreateRequest{Country: "DE", Proto: ProtoOpenVPNUDP}); err == nil {
		t.Fatal("Mullvad has no OpenVPN here")
	}
	// Surfshark: key first, credentials later; uplink names carry the protocol
	priv, _ := NewKey()
	if err := mgr.SetAccount(ctx, "surfshark", Account{"private_key": priv}); err != nil {
		t.Fatal(err)
	}
	res, err = mgr.Create(ctx, "surfshark", CreateRequest{Country: "DE", City: "frankfurt-am-main", Proto: ProtoOpenVPNUDP})
	if err != nil || res[0].Error == "" {
		t.Fatalf("OpenVPN without credentials must fail per server: %v %+v", err, res)
	}
	if err := mgr.SetAccount(ctx, "surfshark", Account{"private_key": priv, "username": "u", "password": "p"}); err != nil {
		t.Fatal(err)
	}
	res, err = mgr.Create(ctx, "surfshark", CreateRequest{Country: "DE", City: "frankfurt-am-main", Proto: ProtoOpenVPNUDP})
	if err != nil || res[0].Uplink != "surfshark-de-fra-udp" {
		t.Fatalf("%v %+v", err, res)
	}
	res, err = mgr.Create(ctx, "surfshark", CreateRequest{Country: "DE", City: "frankfurt-am-main", Proto: ProtoIPsec})
	if err != nil || res[0].Uplink != "surfshark-de-fra-ipsec" {
		t.Fatalf("%v %+v", err, res)
	}
	for _, x := range mgr.List() {
		if x.Uplink == "surfshark-de-fra-ipsec" && x.Proto != ProtoIPsec {
			t.Fatal("protocol not kept")
		}
	}
	// renewal of an OpenVPN uplink keeps it OpenVPN
	if _, err := mgr.Refresh(ctx, "surfshark-de-fra-udp"); err != nil {
		t.Fatal(err)
	}
	for _, u := range db.ups {
		if u.Name == "surfshark-de-fra-udp" && !openvpn.IsProfile(u.Conf) {
			t.Fatal("renewal turned OpenVPN into WireGuard")
		}
	}
}

// TestAirVPN: public status list (countries, cities, load, health), API key
// check, WireGuard and OpenVPN profiles from the generator (IPv6 removed).
func TestAirVPN(t *testing.T) {
	var gen []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"result":"ok","servers":[
{"public_name":"Achernar","country_name":"Switzerland","country_code":"ch","location":"Zurich","currentload":96,"health":"ok","ip_v4_in1":"185.156.175.170"},
{"public_name":"Alphard","country_name":"Germany","country_code":"de","location":"Frankfurt","currentload":40,"health":"ok","ip_v4_in1":"185.1.1.1"},
{"public_name":"Bellatrix","country_name":"Germany","country_code":"de","location":"Frankfurt","currentload":12,"health":"ok","ip_v4_in1":"185.1.1.2"},
{"public_name":"Castor","country_name":"Germany","country_code":"de","location":"Berlin","currentload":5,"health":"error","ip_v4_in1":"185.1.1.3"},
{"public_name":"Diadem","country_name":"Germany","country_code":"de","location":"Berlin","currentload":30,"health":"ok","ip_v4_in1":"185.1.1.4"}]}`))
	})
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("API-KEY") != "air-key" {
			_, _ = w.Write([]byte(`{"result":"No user"}`))
			return false
		}
		return true
	}
	mux.HandleFunc("/api/userinfo/", func(w http.ResponseWriter, r *http.Request) {
		if auth(w, r) {
			_, _ = w.Write([]byte(`{"user":{"login":"alice"},"result":"ok"}`))
		}
	})
	mux.HandleFunc("/api/generator/", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		q := r.URL.Query()
		gen = append(gen, q.Encode())
		if strings.HasPrefix(q.Get("protocols"), "openvpn_") {
			kind := "udp"
			if strings.Contains(q.Get("protocols"), "_tcp_") {
				kind = "tcp"
			}
			_, _ = w.Write([]byte(strings.Replace(testOVPN(t, "185.1.1.2", kind), "auth-user-pass\n", "", 1) + airClientCert(t)))
			return
		}
		_, _ = w.Write([]byte("[Interface]\r\nAddress = 10.128.0.9/32, fd7d:76ee:e68f:a993::9/128\r\nPrivateKey = " + airTestPriv(t) + "\r\nMTU = 1320\r\nDNS = 10.128.0.1, fd7d:76ee:e68f:a993::1\r\n\r\n[Peer]\r\nPublicKey = " + testServerPub + "\r\nPresharedKey = " + testServerPub + "\r\nEndpoint = 185.1.1.2:1637\r\nAllowedIPs = 0.0.0.0/0, ::/0\r\nPersistentKeepalive = 15\r\n"))
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	AirAPI = s.URL + "/api"
	z := &air{}
	ctx := context.Background()
	locs, err := z.Locations(ctx)
	if err != nil || len(locs) != 2 || locs[0].Code != "DE" || len(locs[0].Cities) != 2 || locs[0].Cities[1].ID != "de-frankfurt" || locs[0].Cities[1].Servers != 2 {
		t.Fatalf("%v %+v", err, locs)
	}
	ss, err := z.Servers(ctx, "DE", "", ProtoWireGuard, 0)
	if err != nil || len(ss) != 3 || ss[0].Host != "bellatrix" || ss[0].Load != 12 || ss[2].Host != "alphard" {
		t.Fatalf("health filter / load order: %v %+v", err, ss)
	}
	if _, err := z.CheckAccount(ctx, Account{"api_key": "wrong"}); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong key: %v", err)
	}
	a, err := z.CheckAccount(ctx, Account{"api_key": " air-key ", "device": "mpvpn"})
	if err != nil || a["api_key"] != "air-key" || a["device"] != "mpvpn" {
		t.Fatalf("%v %+v", err, a)
	}
	ss[0].Proto = ProtoWireGuard
	conf, err := z.Config(ctx, a, ss[0], "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Address = 10.128.0.9/32\n", "DNS = 10.128.0.1\n", "AllowedIPs = 0.0.0.0/0\n", "Endpoint = 185.1.1.2:1637", "PresharedKey = "} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "::") || strings.Contains(conf, "\r") {
		t.Fatalf("IPv6 or CR left:\n%s", conf)
	}
	if _, err := wgquick.Parse(conf); err != nil {
		t.Fatalf("not a usable wg-quick profile: %v", err)
	}
	if !strings.Contains(gen[0], "device=mpvpn") || !strings.Contains(gen[0], "servers=bellatrix") || !strings.Contains(gen[0], "protocols=wireguard_1_udp_1637") || !strings.Contains(gen[0], "iplayer_exit=ipv4") {
		t.Fatalf("generator query: %s", gen[0])
	}
	for _, p := range []string{ProtoOpenVPNUDP, ProtoOpenVPNTCP} {
		ss[0].Proto = p
		conf, err := z.Config(ctx, Account{"api_key": "air-key"}, ss[0], "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openvpn.Parse(conf); err != nil {
			t.Fatalf("%s: not a usable OpenVPN profile: %v", p, err)
		}
	}
	if !strings.Contains(gen[1], "protocols=openvpn_1_udp_443") || !strings.Contains(gen[1], "device=default") || !strings.Contains(gen[2], "openvpn_1_tcp_443") {
		t.Fatalf("generator queries: %v", gen)
	}
}

func airTestPriv(t *testing.T) string {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// airClientCert: inline client certificate and key, as AirVPN's profiles
// carry them (no user name and password).
func airClientCert(t *testing.T) string {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "airvpn-client"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return "<cert>\n" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + "</cert>\n<key>\n" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})) + "</key>\n"
}

// mullvadAllowedForTest makes sure the API switch is on for one test.
func mullvadAllowedForTest(t *testing.T) {
	old := MullvadAPIAllowed()
	SetMullvadAPI(true)
	t.Cleanup(func() { SetMullvadAPI(old) })
}

// TestMullvadAPIDefaultOn: the Mullvad assistant is available by default.
func TestMullvadAPIDefaultOn(t *testing.T) {
	if !MullvadAPIAllowed() || UnavailableReason("mullvad") != "" {
		t.Fatal("Mullvad API should be on by default")
	}
}

// TestMullvadSwitchOff: with mullvad_api=no no Mullvad API call happens –
// relay list, account check, config and SOCKS5 list are refused with the
// reason, and the provider reports it for the assistant.
func TestMullvadSwitchOff(t *testing.T) {
	old := MullvadAPIAllowed()
	SetMullvadAPI(false)
	t.Cleanup(func() { SetMullvadAPI(old) })
	calls := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	t.Cleanup(s.Close)
	oldR, oldW := MullvadRelays, MullvadWG
	MullvadRelays, MullvadWG = s.URL+"/relays", s.URL+"/wg"
	t.Cleanup(func() { MullvadRelays, MullvadWG = oldR, oldW })
	m := &mullvad{}
	ctx := context.Background()
	if _, err := m.Locations(ctx); !errors.Is(err, ErrMullvadOff) {
		t.Fatalf("locations: %v", err)
	}
	if _, err := m.Servers(ctx, "DE", "", ProtoWireGuard, 3); !errors.Is(err, ErrMullvadOff) {
		t.Fatalf("servers: %v", err)
	}
	if _, err := m.CheckAccount(ctx, Account{"account": "1234567890123456"}); !errors.Is(err, ErrMullvadOff) {
		t.Fatalf("account: %v", err)
	}
	if _, err := m.Config(ctx, Account{"account": "1234567890123456", "_wgkey": "k", "_addr": "10.64.0.2/32"}, Server{Host: "de-fra-wg-001"}, ""); !errors.Is(err, ErrMullvadOff) {
		t.Fatalf("config: %v", err)
	}
	if _, err := SOCKSRelays(ctx, "DE", ""); !errors.Is(err, ErrMullvadOff) {
		t.Fatalf("socks: %v", err)
	}
	if calls != 0 {
		t.Fatalf("%d requests reached the Mullvad API", calls)
	}
	if UnavailableReason("mullvad") == "" || UnavailableReason("ivpn") != "" {
		t.Fatal("UnavailableReason")
	}
}
