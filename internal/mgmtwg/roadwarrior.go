package mgmtwg

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Road-warrior access: the same WireGuard server as the management tunnel,
// but on its own interface (mpvpn-rw) and network, with a preshared key per
// device and a small MTU for mobile networks. Its devices send ALL their
// traffic through the box: it is forwarded into the MPVPN tunnel (capture
// mode) and leaves over the uplinks like the traffic of a LAN device. The
// firewall (stack.InputGuard.RoadWarrior) lets these devices reach only DNS on
// the box and – unless LAN access is on – only the tunnel.

// RWInterface is the name of the road-warrior interface.
const RWInterface = "mpvpn-rw"

// RW defaults.
const (
	RWPort      = 51831
	RWAddress   = "10.255.78.1/24"
	RWMTU       = 1280
	RWKeepalive = 25
)

// NewPSK returns a new WireGuard preshared key (base64, 32 random bytes). It
// adds a symmetric secret to the handshake, so recorded traffic stays safe
// even if X25519 is broken later (e.g. by a quantum computer).
func NewPSK() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// RWOptions are the road-warrior settings (config section roadwarrior).
type RWOptions struct {
	Enabled   bool
	Port      int
	Address   string
	Endpoint  string
	MTU       int
	DNS       string
	Keepalive int
	Mark      uint32
	// PSKService: devices can fetch fresh preshared keys (psk.go).
	PSKService bool
}

// RWFromSettings builds the road-warrior server config from the settings and
// the database (key, devices, preshared keys).
func RWFromSettings(db Store, o RWOptions) (Config, error) {
	c := Config{Enabled: o.Enabled, Interface: RWInterface, Port: o.Port, Endpoint: o.Endpoint,
		MTU: o.MTU, ClientDNS: o.DNS, Keepalive: o.Keepalive, Mark: o.Mark, PSKService: o.PSKService}
	if c.PSKService {
		var err error
		if c.PSKKey, err = pskServiceKey(db); err != nil {
			return Config{}, err
		}
	}
	return rwSpace.fromSettings(db, c, o.Address)
}

// RWPeers returns the road-warrior devices (with their preshared keys).
func RWPeers(db Store) []Peer { return rwSpace.peerList(db) }

// RWAddPeer creates a road-warrior device (key, preshared key, address) and
// returns its WireGuard file. Private key and preshared key leave the box only
// in this file; the box keeps the public key and the preshared key (encrypted).
func RWAddPeer(db Store, c Config, name string) (Peer, string, error) {
	return rwSpace.addPeer(db, c, name, RWClientConfig)
}

// RWAddTelegramPeer is RWAddPeer for a device that uses the tunnel for the
// Telegram proxy on the box and nothing else.
func RWAddTelegramPeer(db Store, c Config, name string) (Peer, string, error) {
	return rwSpace.addPeer(db, c, name, func(c Config, p Peer, priv string) string {
		return rwFile(c, p, priv, c.Address.Addr().String()+"/32")
	})
}

// RWRemovePeer deletes a road-warrior device; it is locked out at the next apply.
func RWRemovePeer(db Store, name string) error {
	if err := rwSpace.removePeer(db, name); err != nil {
		return err
	}
	return rwDropH3(db, name)
}

// RWClientConfig is the wg-quick file for a road-warrior device: everything
// goes through the tunnel. ::/0 is routed into the tunnel as well although
// MPVPN has no IPv6 – the box drops it, so the device cannot leak IPv6 past
// the tunnel on a mobile network that offers it.
func RWClientConfig(c Config, p Peer, priv string) string {
	return rwFile(c, p, priv, "")
}

// rwFile: only limits the file to some addresses, without the DNS server.
func rwFile(c Config, p Peer, priv, only string) string {
	srvPub, _ := PublicKey(c.PrivateKey)
	ep := c.Endpoint
	if ep == "" {
		ep = "YOUR-PUBLIC-ADDRESS"
	}
	if _, _, err := netSplit(ep); err != nil {
		ep = ep + ":" + strconv.Itoa(c.Port)
	}
	dns := strings.TrimSpace(c.ClientDNS)
	if dns == "" {
		dns = c.Address.Addr().String()
	}
	var b strings.Builder
	about, dnsLine, allowed := "All traffic of this device goes through the MPVPN box and its uplinks.", "DNS = "+dns+"\n", "0.0.0.0/0, ::/0"
	if only != "" {
		about, dnsLine, allowed = "Only for the Telegram proxy of the MPVPN box: everything else bypasses this tunnel.", "", only
	}
	fmt.Fprintf(&b, "# MPVPN road-warrior access – %s\n# %s\n", p.Name, about)
	if l := c.pskLine(); l != "" && p.PSK != "" {
		fmt.Fprintf(&b, "# MPVPN and MPVPN Lite fetch a fresh preshared key here every hour; other apps ignore this line:\n%s\n", l)
	}
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/32\n%sMTU = %d\n\n", priv, p.IP, dnsLine, c.mtu())
	fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\n", srvPub)
	if p.PSK != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", p.PSK)
	}
	fmt.Fprintf(&b, "AllowedIPs = %s\nEndpoint = %s\n", allowed, ep)
	if c.Keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", c.Keepalive)
	}
	return b.String()
}

// HTTP/3 access (internal/hy2): every road-warrior device also has a password
// for the Hysteria-2-compatible login. The box keeps only its SHA-256 (the
// password is 128 random bits), so the link is shown once, like the file.
const h3Secret = "rw_h3_pw"

func h3Hashes(db Store) map[string]string {
	m := map[string]string{}
	if v, _ := db.GetSecret(h3Secret); v != "" {
		_ = json.Unmarshal([]byte(v), &m)
	}
	return m
}

func saveH3(db Store, m map[string]string) error {
	if len(m) == 0 {
		return db.SetSecret(h3Secret, "")
	}
	b, _ := json.Marshal(m)
	return db.SetSecret(h3Secret, string(b))
}

// H3Hash is the stored form of an HTTP/3 password.
func H3Hash(pw string) string {
	s := sha256.Sum256([]byte(pw))
	return hex.EncodeToString(s[:])
}

// RWNewH3Password gives a device a new HTTP/3 password (the old one stops
// working at the next apply) and returns it.
func RWNewH3Password(db Store, name string) (string, error) {
	found := false
	for _, p := range RWPeers(db) {
		found = found || p.Name == name
	}
	if !found {
		return "", fmt.Errorf("device %q not found", name)
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	pw := base64.RawURLEncoding.EncodeToString(b)
	m := h3Hashes(db)
	m[name] = H3Hash(pw)
	return pw, saveH3(db, m)
}

// RWH3Hashes returns device name → password hash.
func RWH3Hashes(db Store) map[string]string { return h3Hashes(db) }

func rwDropH3(db Store, name string) error {
	m := h3Hashes(db)
	if _, ok := m[name]; !ok {
		return nil
	}
	delete(m, name)
	return saveH3(db, m)
}

// H3Link is the share link (hysteria2://) for a device: the apps sing-box,
// Shadowrocket, Stash, Hiddify, v2rayNG and the Hysteria app import it as text
// or QR code. host is the public name, sni the certificate name; pin is the
// SHA-256 of a self-signed certificate ("" with a real one).
func H3Link(name, pw, host string, port int, sni, pin string) string {
	if host == "" {
		host = "YOUR-PUBLIC-ADDRESS"
	}
	q := url.Values{}
	if sni != "" {
		q.Set("sni", sni)
	}
	if pin != "" {
		q.Set("insecure", "1")
		q.Set("pinSHA256", pin)
	}
	u := url.URL{Scheme: "hysteria2", User: url.User(pw), Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: "/", RawQuery: q.Encode(), Fragment: name}
	return u.String()
}
