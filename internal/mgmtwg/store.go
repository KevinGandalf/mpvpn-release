package mgmtwg

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"time"
)

// Store is the part of the admin database the management tunnel uses:
// the server key (encrypted secret) and the device list (setting).
type Store interface {
	GetSetting(key string) (string, error)
	SetSetting(key, value string) error
	GetSecret(key string) (string, error)
	SetSecret(key, value string) error
}

const (
	keySecret  = "mgmt_wg_key"
	peersKey   = "mgmt_wg_peers"
	maxDevices = 32
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}$`)

// ServerKey returns the box's management key, creating it on first use.
func ServerKey(db Store) (string, error) {
	if k, _ := db.GetSecret(keySecret); k != "" {
		return k, nil
	}
	k, err := NewKey()
	if err != nil {
		return "", err
	}
	return k, db.SetSecret(keySecret, k)
}

// Peers returns the stored admin devices.
func Peers(db Store) []Peer {
	v, _ := db.GetSetting(peersKey)
	return DecodePeers(v)
}

// AddPeer creates a device with a new key and the next free address and
// returns the wg-quick file for it (the private key exists only in that file).
func AddPeer(db Store, c Config, name string) (Peer, string, error) {
	if !nameRE.MatchString(name) {
		return Peer{}, "", errors.New("device name: letters, digits, space . _ - (max. 32)")
	}
	peers := Peers(db)
	if len(peers) >= maxDevices {
		return Peer{}, "", fmt.Errorf("at most %d devices", maxDevices)
	}
	for _, p := range peers {
		if p.Name == name {
			return Peer{}, "", fmt.Errorf("device %q exists already", name)
		}
	}
	ip, err := NextIP(c.Address, peers)
	if err != nil {
		return Peer{}, "", err
	}
	priv, err := NewKey()
	if err != nil {
		return Peer{}, "", err
	}
	pub, _ := PublicKey(priv)
	p := Peer{Name: name, PublicKey: pub, IP: ip.String(), Created: time.Now().UTC().Truncate(time.Second)}
	if err := db.SetSetting(peersKey, EncodePeers(append(peers, p))); err != nil {
		return Peer{}, "", err
	}
	if c.PrivateKey == "" {
		if c.PrivateKey, err = ServerKey(db); err != nil {
			return Peer{}, "", err
		}
	}
	return p, ClientConfig(c, p, priv), nil
}

// RemovePeer deletes a device; its key stops working at the next apply.
func RemovePeer(db Store, name string) error {
	peers := Peers(db)
	out := peers[:0]
	found := false
	for _, p := range peers {
		if p.Name == name {
			found = true
			continue
		}
		out = append(out, p)
	}
	if !found {
		return fmt.Errorf("device %q not found", name)
	}
	return db.SetSetting(peersKey, EncodePeers(out))
}

// FromSettings builds the tunnel config from the settings values and the
// database (key, devices). The key is created when the tunnel is enabled.
func FromSettings(db Store, enabled bool, port int, address, endpoint string, adminPort int, mark uint32) (Config, error) {
	pfx, err := netip.ParsePrefix(address)
	if err != nil {
		return Config{}, fmt.Errorf("management address %q: %w", address, err)
	}
	c := Config{Enabled: enabled, Port: port, Address: pfx, Endpoint: endpoint, AdminPort: adminPort, Mark: mark, Peers: Peers(db)}
	if enabled {
		if c.PrivateKey, err = ServerKey(db); err != nil {
			return Config{}, err
		}
	} else {
		c.PrivateKey, _ = db.GetSecret(keySecret)
	}
	return c, nil
}
