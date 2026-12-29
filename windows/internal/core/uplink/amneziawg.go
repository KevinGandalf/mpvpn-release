package uplink

import (
	"github.com/KevinGandalf/mpvpn-win/internal/core/wgquick"
	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

// AmneziaWG uplinks
//
// AmneziaWG is WireGuard with obfuscation on the wire: junk datagrams before
// the handshake (Jc, Jmin, Jmax), random padding in front of the handshake,
// cookie and data messages (S1–S4), other message type values (H1–H4, also
// ranges) and imitated protocol packets before the handshake (I1–I5).
// The cryptography is plain WireGuard.
//
// A wg-quick file with any of these fields in [Interface] runs on
// amneziawg-go (MIT, a fork of wireguard-go) instead of wireguard-go. Only the
// device differs: the userspace network stack (gVisor), health checks,
// self-heal, post-quantum PSK (ephemeral peer), rotation and the [Transport]
// fallbacks are the same code as for WireGuard uplinks. Both ends must use
// the same parameters; with all of them unset AmneziaWG talks plain
// WireGuard.

// wgDevice is what an uplink needs from a WireGuard implementation:
// golang.zx2c4.com/wireguard/device or amneziawg-go/device.
type wgDevice interface {
	IpcSet(uapiConf string) error
	IpcGet() (string, error)
	Up() error
	Close()
}

// newAWGDevice starts amneziawg-go on the netstack TUN. bind nil: amneziawg's
// own UDP bind; else the MPVPN bind (transport fallbacks, HTTPS wrapper).
func newAWGDevice(name string, t tun.Device, bind conn.Bind) wgDevice {
	var b awgconn.Bind
	if bind == nil {
		b = awgconn.NewDefaultBind()
	} else {
		b = &awgBind{b: bind}
	}
	return awgdevice.NewDevice(newAWGTun(t), b, awgdevice.NewLogger(awgdevice.LogLevelError, name+" "))
}

// awgTun hands the gVisor netstack TUN (wireguard-go's tun.Device) to
// amneziawg-go. The interfaces are identical except for the named event type.
type awgTun struct {
	tun.Device
	ev chan awgtun.Event
}

func newAWGTun(t tun.Device) *awgTun {
	a := &awgTun{Device: t, ev: make(chan awgtun.Event, 4)}
	go func() {
		defer close(a.ev)
		for e := range t.Events() {
			a.ev <- awgtun.Event(e)
		}
	}()
	return a
}

func (a *awgTun) Events() <-chan awgtun.Event { return a.ev }

// awgBind adapts a wireguard-go conn.Bind to amneziawg-go's conn.Bind (the
// same methods, only the endpoint types are named differently).
type awgBind struct{ b conn.Bind }

type awgEndpoint struct{ conn.Endpoint }

func (a *awgBind) Open(port uint16) ([]awgconn.ReceiveFunc, uint16, error) {
	fns, p, err := a.b.Open(port)
	if err != nil {
		return nil, 0, err
	}
	out := make([]awgconn.ReceiveFunc, len(fns))
	for i, f := range fns {
		f := f
		var eps []conn.Endpoint // one receive goroutine per func: reused
		out[i] = func(packets [][]byte, sizes []int, aeps []awgconn.Endpoint) (int, error) {
			if len(eps) < len(aeps) {
				eps = make([]conn.Endpoint, len(aeps))
			}
			n, err := f(packets, sizes, eps[:len(aeps)])
			for j := 0; j < n; j++ {
				aeps[j] = awgEndpoint{eps[j]}
			}
			return n, err
		}
	}
	return out, p, nil
}

func (a *awgBind) Close() error           { return a.b.Close() }
func (a *awgBind) SetMark(m uint32) error { return a.b.SetMark(m) }
func (a *awgBind) BatchSize() int         { return a.b.BatchSize() }
func (a *awgBind) Send(bufs [][]byte, ep awgconn.Endpoint) error {
	var e conn.Endpoint
	if w, ok := ep.(awgEndpoint); ok {
		e = w.Endpoint
	}
	return a.b.Send(bufs, e)
}
func (a *awgBind) ParseEndpoint(s string) (awgconn.Endpoint, error) {
	e, err := a.b.ParseEndpoint(s)
	if err != nil {
		return nil, err
	}
	return awgEndpoint{e}, nil
}

// Transport reports the transport of the wrapped bind ("" for plain UDP).
func (a *awgBind) Transport() string {
	if t, ok := a.b.(interface{ Transport() string }); ok {
		return t.Transport()
	}
	return ""
}

// IsAmneziaWG reports whether conf is an AmneziaWG (awg-quick) file.
func IsAmneziaWG(conf string) bool { return wgquick.IsAmneziaWG(conf) }
