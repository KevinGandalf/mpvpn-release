package mgmtwg

import (
	"context"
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
)

type memStore struct{ s, sec map[string]string }

func newMem() *memStore                                 { return &memStore{map[string]string{}, map[string]string{}} }
func (m *memStore) GetSetting(k string) (string, error) { return m.s[k], nil }
func (m *memStore) SetSetting(k, v string) error        { m.s[k] = v; return nil }
func (m *memStore) GetSecret(k string) (string, error)  { return m.sec[k], nil }
func (m *memStore) SetSecret(k, v string) error         { m.sec[k] = v; return nil }
func (m *memStore) InitSecret(k, v string) (string, error) {
	if m.sec[k] == "" {
		m.sec[k] = v
	}
	return m.sec[k], nil
}

func TestPeersAndClientFile(t *testing.T) {
	db := newMem()
	c, err := FromSettings(db, true, 51830, "10.255.77.1/24", "home.example.org", 8443, 0)
	if err != nil {
		t.Fatal(err)
	}
	p1, file, err := AddPeer(db, c, "laptop")
	if err != nil || p1.IP != "10.255.77.2" {
		t.Fatalf("add: %+v %v", p1, err)
	}
	p2, _, _ := AddPeer(db, c, "phone")
	if p2.IP != "10.255.77.3" {
		t.Fatalf("second address %s", p2.IP)
	}
	if _, _, err := AddPeer(db, c, "laptop"); err == nil {
		t.Fatal("duplicate name accepted")
	}
	if _, _, err := AddPeer(db, c, "bad/name"); err == nil {
		t.Fatal("bad name accepted")
	}
	for _, want := range []string{"Address = 10.255.77.2/32", "AllowedIPs = 10.255.77.0/24", "Endpoint = home.example.org:51830", "https://10.255.77.1:8443/"} {
		if !strings.Contains(file, want) {
			t.Fatalf("client file lacks %q:\n%s", want, file)
		}
	}
	if err := RemovePeer(db, "laptop"); err != nil || len(Peers(db)) != 1 {
		t.Fatal("remove")
	}
	p3, _, _ := AddPeer(db, c, "tablet")
	if p3.IP != "10.255.77.2" {
		t.Fatalf("freed address not reused: %s", p3.IP)
	}
}

// End to end (root + /dev/net/tun): an admin device (userspace WireGuard)
// reaches a service on the box's management address through the tunnel.
func TestTunnelEndToEnd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("no /dev/net/tun")
	}
	db := newMem()
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	c, err := FromSettings(db, true, port, "10.255.99.1/24", "127.0.0.1", 8443, 0)
	if err != nil {
		t.Fatal(err)
	}
	p, file, err := AddPeer(db, c, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	c.Peers = Peers(db)
	s := New()
	if err := s.Apply(c); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	ln, err := net.Listen("tcp4", "10.255.99.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "admin ui, you are "+r.RemoteAddr) }))

	// the admin device, from the generated file
	val := func(k string) string {
		for _, l := range strings.Split(file, "\n") {
			if a, b, ok := strings.Cut(l, " = "); ok && a == k {
				return b
			}
		}
		return ""
	}
	tu, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(p.IP)}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tu, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "client "))
	defer dev.Close()
	hx := func(b64 string) string {
		raw, _ := base64.StdEncoding.DecodeString(b64)
		return hex.EncodeToString(raw)
	}
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=10.255.99.0/24\npersistent_keepalive_interval=1\n",
		hx(val("PrivateKey")), hx(val("PublicKey")), val("Endpoint"))); err != nil {
		t.Fatal(err)
	}
	dev.Up()
	cl := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, n, a string) (net.Conn, error) { return tnet.DialContext(ctx, n, a) }}, Timeout: 5 * time.Second}
	var body string
	for i := 0; i < 10 && body == ""; i++ {
		if r, err := cl.Get("http://" + ln.Addr().String() + "/"); err == nil {
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			body = string(b)
		} else {
			time.Sleep(300 * time.Millisecond)
		}
	}
	if !strings.Contains(body, "you are 10.255.99.2:") {
		t.Fatalf("through the tunnel: %q", body)
	}
	st := s.Status()
	if !st.Running || len(st.Peers) != 1 || st.Peers[0].LastHandshake.IsZero() {
		t.Fatalf("status %+v", st)
	}
	// device removed → reconfigured live, the key no longer works
	RemovePeer(db, "laptop")
	c.Peers = Peers(db)
	if err := s.Apply(c); err != nil {
		t.Fatal(err)
	}
	if len(s.Status().Peers) != 0 {
		t.Fatal("peer still listed")
	}
	s.Apply(Config{})
	if s.Status().Running {
		t.Fatal("still running after disable")
	}
}
