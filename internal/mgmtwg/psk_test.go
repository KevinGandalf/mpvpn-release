package mgmtwg

import (
	"context"
	"crypto/ecdh"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/KevinGandalf/mpvpn-Full/internal/pskservice"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

func TestPSKFileLine(t *testing.T) {
	db := newMem()
	o := RWOptions{Enabled: true, Port: RWPort, Address: RWAddress, PSKService: true}
	c, err := RWFromSettings(db, o)
	if err != nil {
		t.Fatal(err)
	}
	_, file, err := RWAddPeer(db, c, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	svc, ok := pskservice.FromConf(file)
	if !ok || svc.Addr.String() != "10.255.78.1:51831" {
		t.Fatalf("%+v %v\n%s", svc, ok, file)
	}
	// uplink.boxFileMarker looks for this line
	if !strings.HasPrefix(file, "# MPVPN road-warrior access") {
		t.Fatal("first line changed: adapt boxFileMarker in internal/uplink")
	}
	// every line of the service is a comment: the WireGuard apps refuse
	// unknown keys and sections
	for _, l := range strings.Split(file, "\n") {
		if strings.Contains(l, "MPVPN") && !strings.HasPrefix(l, "#") {
			t.Fatalf("not a comment: %q", l)
		}
	}
	// the pin survives a restart
	c2, _ := RWFromSettings(db, o)
	if c2.pskLine() != svc.Line() {
		t.Fatal("pin changed")
	}
	o.PSKService = false
	c, _ = RWFromSettings(db, o)
	if _, file, _ = RWAddPeer(db, c, "phone"); strings.Contains(file, "MPVPN-PSK") {
		t.Fatal("line although the service is off")
	}
}

type pskRig struct {
	*testing.T
	db  *memStore
	c   Config
	s   *Server
	url string
}

func newPSKRig(t *testing.T, network string) *pskRig {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("no /dev/net/tun")
	}
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	t.Parallel() // own interface and network per test
	r := &pskRig{T: t, db: newMem(), s: New()}
	var err error
	if r.c, err = RWFromSettings(r.db, RWOptions{Enabled: true, Port: port, Address: network, Endpoint: "127.0.0.1", MTU: RWMTU, PSKService: true}); err != nil {
		t.Fatal(err)
	}
	r.c.Interface = "rwt" + strings.Split(network, ".")[2]
	t.Cleanup(r.s.Close)
	return r
}

func (r *pskRig) add(name string) string {
	r.Helper()
	_, file, err := RWAddPeer(r.db, r.c, name)
	if err != nil {
		r.Fatal(err)
	}
	r.apply()
	return file
}

func (r *pskRig) apply() {
	r.Helper()
	r.c.Peers = RWPeers(r.db)
	if err := r.s.Apply(r.c); err != nil {
		r.Fatal(err)
	}
}

func (r *pskRig) web() {
	ln, err := net.Listen("tcp4", r.c.Address.Addr().String()+":8080")
	if err != nil {
		r.Fatal(err)
	}
	r.Cleanup(func() { ln.Close() })
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { fmt.Fprint(w, "hello") }))
	r.url = "http://" + ln.Addr().String() + "/"
}

func (r *pskRig) wait(what string, d time.Duration, f func() bool) {
	r.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if f() {
			return
		}
	}
	r.Fatalf("timeout: %s\n%+v", what, r.s.Status())
}

func (r *pskRig) rotated(i int) time.Time { return r.s.Status().Peers[i].PSKRotated }

// The real client (a WireGuard uplink of MPVPN, also in MPVPN Lite) with the
// device file: gets a key by itself, keeps it over a config change, survives
// its own restart and one of the box.
func TestPSKServiceWithUplink(t *testing.T) {
	r := newPSKRig(t, "10.255.97.1/24")
	file := r.add("laptop")
	r.web()
	start := func() *uplink.WGUplink {
		u, err := uplink.NewWGUplink("box", file, netip.MustParseAddr("10.255.97.2"), RWMTU, 1, false)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	get := func(u *uplink.WGUplink) error {
		cl := &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: u.DialContext}}
		res, err := cl.Get(r.url)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		_, err = io.ReadAll(res.Body)
		return err
	}
	u := start()
	r.wait("first key", 10*time.Second, func() bool { _ = get(u); return !r.rotated(0).IsZero() })
	if err := get(u); err != nil {
		t.Fatal(err)
	}
	if st := u.Status(); st["pq"] != true || st["group"] != "X25519MLKEM768" || st["pq_required"] != false {
		t.Fatalf("uplink status %v", st)
	}
	// a new device must not disturb the others
	since := r.rotated(0)
	r.add("other")
	t0 := time.Now()
	if err := get(u); err != nil || time.Since(t0) > 500*time.Millisecond {
		t.Fatalf("after a config change: %v, %v", err, time.Since(t0))
	}
	if st := r.s.Status(); st.Peers[0].Name != "laptop" || !st.Peers[0].PSKRotated.Equal(since) || st.Peers[0].RX == 0 {
		t.Fatalf("%+v", st)
	}
	// restart of the device: its file still works, then a new key
	u.Close()
	u = start()
	defer u.Close()
	r.wait("key after the device restarted", 10*time.Second, func() bool {
		_ = get(u)
		s := r.rotated(0)
		return !s.IsZero() && !s.Equal(since)
	})
	if err := get(u); err != nil {
		t.Fatal(err)
	}
	raw, _ := r.s.dev.IpcGet()
	if n := strings.Count(raw, "public_key="); n != 3 { // two devices, one short-lived key
		t.Fatalf("%d peers on the box", n)
	}
}

// dev is a bare WireGuard client.
type rawDev struct {
	dev  *device.Device
	net  *netstack.Net
	key  *ecdh.PrivateKey
	psk  []byte
	srv  string // hex
	svc  pskservice.Service
	file string
}

func (r *pskRig) raw(file, ip string) *rawDev {
	r.Helper()
	val := func(k string) []byte {
		for _, l := range strings.Split(file, "\n") {
			if a, b, ok := strings.Cut(l, " = "); ok && a == k {
				raw, _ := base64.StdEncoding.DecodeString(b)
				return raw
			}
		}
		return nil
	}
	tu, tn, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(ip)}, nil, RWMTU)
	if err != nil {
		r.Fatal(err)
	}
	d := &rawDev{dev: device.NewDevice(tu, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, "")), net: tn, psk: val("PresharedKey"), srv: hex.EncodeToString(val("PublicKey")), file: file}
	r.Cleanup(d.dev.Close)
	d.key, _ = ecdh.X25519().NewPrivateKey(val("PrivateKey"))
	d.svc, _ = pskservice.FromConf(file)
	if err := d.dev.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%s\npreshared_key=%x\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n", d.key.Bytes(), d.srv, d.psk, r.c.Port)); err != nil {
		r.Fatal(err)
	}
	d.dev.Up()
	return d
}

func (d *rawDev) fetch(svc pskservice.Service, key *ecdh.PrivateKey, psk []byte) (*pskservice.Result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return pskservice.Fetch(ctx, d.net.DialContext, svc, key, psk)
}

// use switches the client to a fetched key and returns how long the tunnel
// was silent.
func (d *rawDev) use(r *pskRig, res *pskservice.Result) time.Duration {
	r.Helper()
	if err := d.dev.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%s\nupdate_only=true\npreshared_key=%x\n", res.PrivateKey, d.srv, res.PSK)); err != nil {
		r.Fatal(err)
	}
	t0 := time.Now()
	r.wait("tunnel after the switch", 10*time.Second, func() bool { return d.ok(r) })
	return time.Since(t0)
}

func (d *rawDev) ok(r *pskRig) bool {
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: d.net.DialContext}}
	res, err := cl.Get(r.url)
	if err == nil {
		res.Body.Close()
	}
	return err == nil
}

func TestPSKRenewAndRefusals(t *testing.T) {
	r := newPSKRig(t, "10.255.96.1/24")
	a := r.raw(r.add("a"), "10.255.96.2")
	b := r.raw(r.add("b"), "10.255.96.3")
	r.web()
	if !a.ok(r) || !b.ok(r) {
		t.Fatal("no tunnel with the files")
	}

	// renewals: the old short-lived peer goes, the traffic counter does not
	var rx int64
	for i := range 3 {
		res, err := a.fetch(a.svc, a.key, a.psk)
		if err != nil {
			t.Fatal(err)
		}
		if res.Renew != pskRenew {
			t.Fatalf("renew %v", res.Renew)
		}
		gap := a.use(r, res)
		t.Logf("switch %d: %v", i+1, gap)
		st := r.s.Status().Peers[0]
		if st.PSKRotated.IsZero() || st.RX <= rx {
			t.Fatalf("%+v (rx before %d)", st, rx)
		}
		rx = st.RX
	}
	raw, _ := r.s.dev.IpcGet()
	if n := strings.Count(raw, "public_key="); n != 3 {
		t.Fatalf("%d peers", n)
	}

	refused := func(what string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", what, err)
		}
	}
	_, err := b.fetch(b.svc, b.key, a.psk)
	refused("wrong static PSK", err, "403")
	_, err = b.fetch(b.svc, a.key, a.psk)
	refused("device a's identity from b's address", err, "403")
	bad := b.svc
	bad.Pin[0] ^= 1
	_, err = b.fetch(bad, b.key, b.psk)
	refused("wrong pin", err, "pin")

	// naming an existing key as the new one
	ask := func(eph []byte) error {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		c, err := b.net.DialContext(ctx, "tcp", b.svc.Addr.String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		cfg := pskservice.TLSConfig()
		cfg.InsecureSkipVerify = true
		tc := tls.Client(c, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			t.Fatal(err)
		}
		cs := tc.ConnectionState()
		q := pskservice.Request{DeviceKey: b.key.PublicKey().Bytes(), EphemeralKey: eph}
		q.Proof, _ = pskservice.ClientProof(&cs, b.psk, q.DeviceKey, q.EphemeralKey)
		_, _, err = r.s.issuePSK(q, netip.MustParseAddr("10.255.96.3"), &cs)
		return err
	}
	refused("a's device key as new key", ask(a.key.PublicKey().Bytes()), "in use")
	refused("own device key as new key", ask(b.key.PublicKey().Bytes()), "in use")
	srv, _ := hex.DecodeString(b.srv)
	refused("the box's key as new key", ask(srv), "in use")
	refused("zero key", ask(make([]byte, 32)), "in use")

	// no classical key exchange, no TLS 1.2
	for what, cfg := range map[string]*tls.Config{
		"X25519 only": {InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519}},
		"TLS 1.2":     {InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12},
	} {
		c, err := b.net.DialContext(context.Background(), "tcp", b.svc.Addr.String())
		if err != nil {
			t.Fatal(err)
		}
		if err := tls.Client(c, cfg).Handshake(); err == nil {
			t.Errorf("%s accepted", what)
		}
		c.Close()
	}
	if !b.ok(r) || !a.ok(r) {
		t.Fatal("a refused request broke a tunnel")
	}

	// a registration nobody uses is dropped, the device stays reachable
	if _, err := b.fetch(b.svc, b.key, b.psk); err != nil {
		t.Fatal(err)
	}
	r.s.mu.Lock()
	r.s.pskReconcile(time.Now().Add(2 * pskPending))
	pend := r.s.eph[base64.StdEncoding.EncodeToString(b.key.PublicKey().Bytes())].pending
	r.s.mu.Unlock()
	if pend != nil || !b.ok(r) {
		t.Fatal("unused registration kept, or tunnel broken")
	}

	// removing the device locks out its short-lived key as well
	if err := RWRemovePeer(r.db, "a"); err != nil {
		t.Fatal(err)
	}
	r.apply()
	if a.ok(r) {
		t.Fatal("removed device still connected")
	}
	if raw, _ = r.s.dev.IpcGet(); strings.Count(raw, "public_key=") != 1 {
		t.Fatalf("peers left:\n%s", raw)
	}
	// switching the service off keeps the tunnel of the file
	r.c.PSKService = false
	r.apply()
	if r.s.Status().PSKService || !b.ok(r) {
		t.Fatal("service still on, or tunnel broken")
	}
}

// The box forgets short-lived keys when it restarts: the device must come
// back with its file by itself and fetch a new key.
func TestPSKBoxRestart(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	r := newPSKRig(t, "10.255.95.1/24")
	file := r.add("laptop")
	r.web()
	u, err := uplink.NewWGUplink("box", file, netip.MustParseAddr("10.255.95.2"), RWMTU, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	uplink.StartHealth(u, "10.255.95.1:8080", 500*time.Millisecond, 500*time.Millisecond, 2)
	r.wait("first key", 10*time.Second, func() bool { return !r.rotated(0).IsZero() })
	r.s.Close()
	r.apply()
	t0 := time.Now()
	r.wait("key after the box restarted", 60*time.Second, func() bool { return !r.rotated(0).IsZero() })
	t.Logf("back after %v", time.Since(t0))
}
