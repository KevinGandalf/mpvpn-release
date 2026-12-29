package uplink

import "sync"

// The connection to the server leaves through the physical network card.
func init() { OVPNDialer = DialPhysical }

var ovpnUps struct {
	sync.Mutex
	m map[*OVPNUplink]struct{}
}

// NewOpenVPN is NewOVPNUplink for a PC that changes networks.
func NewOpenVPN(name, profile string, mtu int) (*OVPNUplink, error) {
	u, err := NewOVPNUplink(name, profile, mtu, 1, false)
	if err != nil {
		return nil, err
	}
	ovpnUps.Lock()
	defer ovpnUps.Unlock()
	if ovpnUps.m == nil {
		ovpnUps.m = map[*OVPNUplink]struct{}{}
	}
	ovpnUps.m[u] = struct{}{}
	return u, nil
}

// moveOpenVPN ends all sessions: their sockets are tied to the old network
// card. The uplinks connect again by themselves.
func moveOpenVPN() {
	ovpnUps.Lock()
	defer ovpnUps.Unlock()
	for u := range ovpnUps.m {
		u.mu.Lock()
		s, closed := u.sess, u.closed
		u.mu.Unlock()
		if closed {
			delete(ovpnUps.m, u)
		} else if s != nil {
			go s.Close()
		}
	}
}

// LastError says why the tunnel is not connected ("" = it is, or it is
// connecting for the first time).
func (u *OVPNUplink) LastError() string {
	e, _ := u.lastErr.Load().(string)
	return e
}
