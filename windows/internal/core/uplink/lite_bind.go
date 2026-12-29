package uplink

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/KevinGandalf/mpvpn-win/internal/core/transport"
	"golang.zx2c4.com/wireguard/conn"
)

// Every tunnel socket must leave through the physical network card, never
// through our own virtual one (that would be a loop). Linux MPVPN uses a
// fwmark for this; here the sockets are tied to an interface index.

var phys struct {
	sync.Mutex
	index uint32 // 0: no physical network at the moment
	set   bool   // false: do not bind at all (tests, not connected)
	binds map[*physBind]struct{}
}

// SetPhysical ties all tunnel sockets, open and future, to interface index.
// 0 means there is no network: tunnels send nothing until the next call.
func SetPhysical(index uint32) { setPhysical(index, true) }

// ClearPhysical lets the system choose the interface again.
func ClearPhysical() { setPhysical(0, false) }

func setPhysical(index uint32, set bool) {
	phys.Lock()
	defer phys.Unlock()
	if phys.index != index || phys.set != set {
		moveOpenVPN()
	}
	phys.index, phys.set = index, set
	for b := range phys.binds {
		_ = b.apply()
	}
}

// physBind is a WireGuard bind that follows SetPhysical, also after
// WireGuard reopened it (self-heal moves the port).
type physBind struct{ conn.Bind }

func (b *physBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	phys.Lock()
	defer phys.Unlock()
	fns, p, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	if phys.set {
		if err := b.apply(); err != nil {
			_ = b.Bind.Close()
			return nil, 0, fmt.Errorf("bind to network card: %w", err)
		}
	}
	if phys.binds == nil {
		phys.binds = map[*physBind]struct{}{}
	}
	phys.binds[b] = struct{}{}
	return fns, p, nil
}

func (b *physBind) Close() error {
	phys.Lock()
	delete(phys.binds, b)
	phys.Unlock()
	return b.Bind.Close()
}

// apply needs phys locked. Tunnel endpoints are IPv4 only.
func (b *physBind) apply() error {
	i, ok := b.Bind.(conn.BindSocketToInterface)
	if !ok {
		return nil
	}
	return i.BindSocketToInterface4(phys.index, phys.set && phys.index == 0)
}

func bindFor(name, rawConf string) (conn.Bind, error) {
	if usesObfuscation(rawConf) {
		return nil, fmt.Errorf("uplink %s uses obfuscation, which MPVPN Lite does not support", name)
	}
	return &physBind{Bind: conn.NewDefaultBind()}, nil
}

func httpsTransport(string) (func(ctx context.Context) (transport.Packet, error), error) {
	return nil, errors.New("MPVPN Lite does not support the https transport")
}

func usesObfuscation(rawConf string) bool {
	for _, line := range strings.Split(rawConf, "\n") {
		if strings.EqualFold(strings.TrimSpace(line), "[obfuscation]") {
			return true
		}
	}
	return false
}
