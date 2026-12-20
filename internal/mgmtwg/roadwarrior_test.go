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

func TestRWClientFileAndPSKStore(t *testing.T) {
	db := newMem()
	c, err := RWFromSettings(db, RWOptions{Enabled: true, Port: RWPort, Address: RWAddress, Endpoint: "home.example.org", MTU: RWMTU, Keepalive: RWKeepalive})
	if err != nil {
		t.Fatal(err)
	}
	p, file, err := RWAddPeer(db, c, "iPhone")
	if err != nil || p.IP != "10.255.78.2" || p.PSK == "" {
		t.Fatalf("add: %+v %v", p, err)
	}
	for _, want := range []string{"Address = 10.255.78.2/32", "DNS = 10.255.78.1", "MTU = 1280", "PresharedKey = " + p.PSK,
		"AllowedIPs = 0.0.0.0/0, ::/0", "Endpoint = home.example.org:51831", "PersistentKeepalive = 25"} {
		if !strings.Contains(file, want) {
			t.Fatalf("client file lacks %q:\n%s", want, file)
		}
	}
	// the PSK is not in the plain peer list, only in the encrypted secret
	if strings.Contains(db.s["rw_wg_peers"], p.PSK) || !strings.Contains(db.sec["rw_wg_psks"], p.PSK) {
		t.Fatal("PSK stored in the wrong place")
	}
	if got := RWPeers(db); len(got) != 1 || got[0].PSK != p.PSK {
		t.Fatalf("peers %+v", got)
	}
	// management devices are separate
	if len(Peers(db)) != 0 {
		t.Fatal("road-warrior device listed as management device")
	}
	// the server config carries the PSK
	c.Peers = RWPeers(db)
	u, err := c.uapi(false)
	if err != nil || !strings.Contains(u, "preshared_key=") {
		t.Fatalf("uapi %v:\n%s", err, u)
	}
	// own DNS
	c.ClientDNS = "9.9.9.9"
	if f := RWClientConfig(c, p, "x"); !strings.Contains(f, "DNS = 9.9.9.9") {
		t.Fatal(f)
	}
	if err := RWRemovePeer(db, "iPhone"); err != nil || len(RWPeers(db)) != 0 || db.sec["rw_wg_psks"] != "" {
		t.Fatalf("remove: %v %q", err, db.sec["rw_wg_psks"])
	}
}

// End to end (root + /dev/net/tun): a road-warrior device with its PSK
// reaches the box through mpvpn-rw (MTU 1280); the same device without the
// PSK gets no handshake.
func TestRWTunnelEndToEnd(t *testing.T) {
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
	c, err := RWFromSettings(db, RWOptions{Enabled: true, Port: port, Address: "10.255.98.1/24", Endpoint: "127.0.0.1", MTU: RWMTU})
	if err != nil {
		t.Fatal(err)
	}
	p, file, err := RWAddPeer(db, c, "phone")
	if err != nil {
		t.Fatal(err)
	}
	c.Peers = RWPeers(db)
	s := New()
	if err := s.Apply(c); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if ifc, err := net.InterfaceByName(RWInterface); err != nil || ifc.MTU != RWMTU {
		t.Fatalf("interface %+v %v", ifc, err)
	}
	ln, err := net.Listen("tcp4", "10.255.98.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello "+r.RemoteAddr) }))

	val := func(k string) string {
		for _, l := range strings.Split(file, "\n") {
			if a, b, ok := strings.Cut(l, " = "); ok && a == k {
				return b
			}
		}
		return ""
	}
	hx := func(b64 string) string {
		raw, _ := base64.StdEncoding.DecodeString(b64)
		return hex.EncodeToString(raw)
	}
	try := func(withPSK bool) string {
		tu, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(p.IP)}, nil, RWMTU)
		if err != nil {
			t.Fatal(err)
		}
		dev := device.NewDevice(tu, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		defer dev.Close()
		u := fmt.Sprintf("private_key=%s\npublic_key=%s\n", hx(val("PrivateKey")), hx(val("PublicKey")))
		if withPSK {
			u += "preshared_key=" + hx(val("PresharedKey")) + "\n"
		}
		u += fmt.Sprintf("endpoint=%s\nallowed_ip=0.0.0.0/0\n", val("Endpoint"))
		if err := dev.IpcSet(u); err != nil {
			t.Fatal(err)
		}
		dev.Up()
		cl := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, n, a string) (net.Conn, error) { return tnet.DialContext(ctx, n, a) }}, Timeout: 2 * time.Second}
		for i := 0; i < 4; i++ {
			if r, err := cl.Get("http://" + ln.Addr().String() + "/"); err == nil {
				b, _ := io.ReadAll(r.Body)
				r.Body.Close()
				return string(b)
			}
		}
		return ""
	}
	if body := try(false); body != "" {
		t.Fatalf("connected without the preshared key: %q", body)
	}
	if body := try(true); !strings.Contains(body, "hello 10.255.98.2:") {
		t.Fatalf("through the tunnel: %q", body)
	}
	if st := s.Status(); st.Interface != RWInterface || len(st.Peers) != 1 || st.Peers[0].LastHandshake.IsZero() {
		t.Fatalf("status %+v", st)
	}
	s.Apply(Config{Interface: RWInterface})
	if _, err := net.InterfaceByName(RWInterface); err == nil {
		t.Fatal("interface still there after disable")
	}
}

func TestH3PasswordAndLink(t *testing.T) {
	db := newMem()
	c, _ := RWFromSettings(db, RWOptions{Enabled: true, Port: RWPort, Address: RWAddress})
	if _, err := RWNewH3Password(db, "ghost"); err == nil {
		t.Fatal("password for an unknown device")
	}
	RWAddPeer(db, c, "Pixel 9")
	pw, err := RWNewH3Password(db, "Pixel 9")
	if err != nil || len(pw) < 20 {
		t.Fatal(pw, err)
	}
	if h := RWH3Hashes(db)["Pixel 9"]; h != H3Hash(pw) || strings.Contains(db.sec[h3Secret], pw) {
		t.Fatal("only the hash may be stored")
	}
	l := H3Link("Pixel 9", pw, "home.example.org", 443, "home.example.org", "")
	if l != "hysteria2://"+pw+"@home.example.org:443/?sni=home.example.org#Pixel%209" {
		t.Fatal(l)
	}
	if l := H3Link("x", pw, "1.2.3.4", 8443, "", "ab12"); !strings.Contains(l, "insecure=1") || !strings.Contains(l, "pinSHA256=ab12") {
		t.Fatal(l)
	}
	RWRemovePeer(db, "Pixel 9")
	if len(RWH3Hashes(db)) != 0 {
		t.Fatal("hash kept after remove")
	}
}
