package mgmtwg

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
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
}

// RWFromSettings builds the road-warrior server config from the settings and
// the database (key, devices, preshared keys).
func RWFromSettings(db Store, o RWOptions) (Config, error) {
	return rwSpace.fromSettings(db, Config{Enabled: o.Enabled, Interface: RWInterface, Port: o.Port, Endpoint: o.Endpoint,
		MTU: o.MTU, ClientDNS: o.DNS, Keepalive: o.Keepalive, Mark: o.Mark}, o.Address)
}

// RWPeers returns the road-warrior devices (with their preshared keys).
func RWPeers(db Store) []Peer { return rwSpace.peerList(db) }

// RWAddPeer creates a road-warrior device (key, preshared key, address) and
// returns its WireGuard file. Private key and preshared key leave the box only
// in this file; the box keeps the public key and the preshared key (encrypted).
func RWAddPeer(db Store, c Config, name string) (Peer, string, error) {
	return rwSpace.addPeer(db, c, name, RWClientConfig)
}

// RWRemovePeer deletes a road-warrior device; it is locked out at the next apply.
func RWRemovePeer(db Store, name string) error { return rwSpace.removePeer(db, name) }

// RWClientConfig is the wg-quick file for a road-warrior device: everything
// goes through the tunnel. ::/0 is routed into the tunnel as well although
// MPVPN has no IPv6 – the box drops it, so the device cannot leak IPv6 past
// the tunnel on a mobile network that offers it.
func RWClientConfig(c Config, p Peer, priv string) string {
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
	fmt.Fprintf(&b, "# MPVPN road-warrior access – %s\n# All traffic of this device goes through the MPVPN box and its uplinks.\n", p.Name)
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = %s\nMTU = %d\n\n", priv, p.IP, dns, c.mtu())
	fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\n", srvPub)
	if p.PSK != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", p.PSK)
	}
	fmt.Fprintf(&b, "AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = %s\n", ep)
	if c.Keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", c.Keepalive)
	}
	return b.String()
}
