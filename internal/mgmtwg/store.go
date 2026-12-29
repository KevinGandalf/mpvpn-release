package mgmtwg

import (
	"encoding/json"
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
	InitSecret(key, value string) (string, error)
}

const (
	keySecret  = "mgmt_wg_key"
	peersKey   = "mgmt_wg_peers"
	maxDevices = 32
)

// space names where one WireGuard server keeps its key, devices and
// (road-warrior only) preshared keys in the admin database.
type space struct {
	key, peers, psks string // psks == "": no preshared keys
	what             string // for messages
}

var (
	mgmtSpace = space{key: keySecret, peers: peersKey, what: "management"}
	rwSpace   = space{key: "rw_wg_key", peers: "rw_wg_peers", psks: "rw_wg_psks", what: "road-warrior"}
)

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}$`)

// serverKey returns the box's key of this server, creating it on first use.
func (sp space) serverKey(db Store) (string, error) {
	if k, _ := db.GetSecret(sp.key); k != "" {
		return k, nil
	}
	k, err := NewKey()
	if err != nil {
		return "", err
	}
	return db.InitSecret(sp.key, k)
}

// peerList returns the stored devices, with their preshared keys.
func (sp space) peerList(db Store) []Peer {
	v, _ := db.GetSetting(sp.peers)
	ps := DecodePeers(v)
	if sp.psks != "" {
		m := sp.pskMap(db)
		for i := range ps {
			ps[i].PSK = m[ps[i].PublicKey]
		}
	}
	return ps
}

func (sp space) pskMap(db Store) map[string]string {
	m := map[string]string{}
	if v, _ := db.GetSecret(sp.psks); v != "" {
		_ = json.Unmarshal([]byte(v), &m)
	}
	return m
}

func (sp space) savePSKs(db Store, m map[string]string) error {
	if len(m) == 0 {
		return db.SetSecret(sp.psks, "")
	}
	b, _ := json.Marshal(m)
	return db.SetSecret(sp.psks, string(b))
}

// addPeer creates a device with a new key (and preshared key) and the next
// free address and returns the wg-quick file for it.
func (sp space) addPeer(db Store, c Config, name string, file func(Config, Peer, string) string) (Peer, string, error) {
	if !nameRE.MatchString(name) {
		return Peer{}, "", errors.New("device name: letters, digits, space . _ - (max. 32)")
	}
	peers := sp.peerList(db)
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
	if sp.psks != "" {
		if p.PSK, err = NewPSK(); err != nil {
			return Peer{}, "", err
		}
		m := sp.pskMap(db)
		m[pub] = p.PSK
		if err := sp.savePSKs(db, m); err != nil {
			return Peer{}, "", err
		}
	}
	if err := db.SetSetting(sp.peers, EncodePeers(append(peers, p))); err != nil {
		return Peer{}, "", err
	}
	if c.PrivateKey == "" {
		if c.PrivateKey, err = sp.serverKey(db); err != nil {
			return Peer{}, "", err
		}
	}
	return p, file(c, p, priv), nil
}

// removePeer deletes a device and its preshared key.
func (sp space) removePeer(db Store, name string) error {
	peers := sp.peerList(db)
	out := peers[:0]
	found := false
	var gone string
	for _, p := range peers {
		if p.Name == name {
			found, gone = true, p.PublicKey
			continue
		}
		out = append(out, p)
	}
	if !found {
		return fmt.Errorf("device %q not found", name)
	}
	if err := db.SetSetting(sp.peers, EncodePeers(out)); err != nil {
		return err
	}
	if sp.psks != "" {
		m := sp.pskMap(db)
		delete(m, gone)
		return sp.savePSKs(db, m)
	}
	return nil
}

// FromSettings builds the tunnel config from the settings values and the
// database (key, devices). The key is created when the tunnel is enabled.
func FromSettings(db Store, enabled bool, port int, address, endpoint string, adminPort int, mark uint32) (Config, error) {
	return mgmtSpace.fromSettings(db, Config{Enabled: enabled, Port: port, Endpoint: endpoint, AdminPort: adminPort, Mark: mark}, address)
}

func (sp space) fromSettings(db Store, c Config, address string) (Config, error) {
	pfx, err := netip.ParsePrefix(address)
	if err != nil {
		return Config{}, fmt.Errorf("%s address %q: %w", sp.what, address, err)
	}
	c.Address, c.Peers = pfx, sp.peerList(db)
	if c.Enabled {
		if c.PrivateKey, err = sp.serverKey(db); err != nil {
			return Config{}, err
		}
	} else {
		c.PrivateKey, _ = db.GetSecret(sp.key)
	}
	return c, nil
}

// ServerKey returns the box's management key, creating it on first use.
func ServerKey(db Store) (string, error) { return mgmtSpace.serverKey(db) }

// Peers returns the stored admin devices.
func Peers(db Store) []Peer { return mgmtSpace.peerList(db) }

// AddPeer creates an admin device with a new key and the next free address
// and returns the wg-quick file for it (the private key exists only there).
func AddPeer(db Store, c Config, name string) (Peer, string, error) {
	return mgmtSpace.addPeer(db, c, name, ClientConfig)
}

// RemovePeer deletes an admin device; its key stops working at the next apply.
func RemovePeer(db Store, name string) error { return mgmtSpace.removePeer(db, name) }
