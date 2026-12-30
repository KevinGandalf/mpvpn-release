package uplink

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"time"
)

type HealthEvent struct {
	Name      string
	Healthy   bool
	RTT       time.Duration
	Timestamp time.Time
}

type HealthEventCallback func(event HealthEvent)

// errPQPending: post-quantum is required and not negotiated yet.
var errPQPending = errors.New("post-quantum key not negotiated yet")

func StartHealth(u Checked, probe string, interval, timeout time.Duration, failThreshold int) {
	StartHealthWithCallback(u, probe, interval, timeout, failThreshold, nil)
}

// StartHealthWithCallback (re)starts the health loop of an uplink: a TCP
// connect to probe through the tunnel every interval.
func StartHealthWithCallback(c Checked, probe string, interval, timeout time.Duration, failThreshold int, cb HealthEventCallback) {
	u := c.tun()
	u.healthMu.Lock()
	if u.healthStop != nil {
		select {
		case <-u.healthStop:
		default:
			close(u.healthStop)
		}
	}
	u.healthStop = make(chan struct{})
	stop := u.healthStop
	u.healthMu.Unlock()

	kick := u.kick
	go func() {
		ok := probeOnce(c, probe, timeout, failThreshold, cb)
		t := time.NewTimer(nextProbe(ok, interval))
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-kick:
				if !t.Stop() {
					select {
					case <-t.C:
					default:
					}
				}
			case <-t.C:
			}
			ok = probeOnce(c, probe, timeout, failThreshold, cb)
			t.Reset(nextProbe(ok, interval))
		}
	}()
}

// rejectAfter is WireGuard's RejectAfterTime: a session key is not used for
// longer than this after its handshake. Every working session re-handshakes
// before (RekeyAfterTime, 120 s), so an older last handshake means the peer
// stopped answering handshakes.
const rejectAfter = 180 * time.Second

type handshaker interface{ LastHandshake() time.Time }

// handshakeLost: the uplink had a handshake, and it is older than rejectAfter.
func handshakeLost(up Checked) bool {
	h, ok := up.(handshaker)
	if !ok {
		return false
	}
	t := h.LastHandshake()
	return !t.IsZero() && time.Since(t) > rejectAfter
}

func handshakeInfo(up Checked) string {
	h, ok := up.(handshaker)
	if !ok {
		return "n/a"
	}
	t := h.LastHandshake()
	if t.IsZero() {
		return "none yet"
	}
	return time.Since(t).Round(time.Second).String() + " ago"
}

// failRetry is the probe spacing while probes fail: a dead tunnel is noticed
// after failThreshold quick retries instead of failThreshold full intervals
// (3 × 5 s), and a recovered one comes back just as fast.
const failRetry = time.Second

func nextProbe(ok bool, interval time.Duration) time.Duration {
	if !ok && interval > failRetry {
		return failRetry
	}
	return interval
}

// A MPVPN box refuses HTTPS to well-known DoH resolvers from its devices, the
// default probe target among them. Port 80 of the same address is open.
const (
	defaultProbe  = "1.1.1.1:443"
	boxSafeProbe  = "1.1.1.1:80"
	boxFileMarker = "# MPVPN road-warrior access" // first line of mgmtwg.RWClientConfig
)

func probeFor(up Checked, probe string) string {
	if b, ok := up.(interface{ behindBox() bool }); ok && b.behindBox() && probe == defaultProbe {
		return boxSafeProbe
	}
	return probe
}

func probeOnce(up Checked, probe string, timeout time.Duration, failThreshold int, cb HealthEventCallback) bool {
	u := up.tun()
	probe = probeFor(up, probe)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	var c net.Conn
	n, err := u.stack()
	if p, ok := up.(interface {
		probeDial(context.Context, string) (net.Conn, error)
	}); ok {
		c, err = p.probeDial(ctx, probe) // proxy uplinks: through the proxy
	} else if err == nil {
		if g, ok := up.(interface{ pqReady() bool }); ok && !g.pqReady() {
			err = errPQPending
		} else {
			c, err = n.DialContext(ctx, "tcp", probe)
		}
	}
	if err != nil {
		fails := int(u.fails.Add(1))
		if fails == failThreshold && !u.probed.Load() {
			slog.Warn("health: uplink not reachable since start", "uplink", u.name, "failures", fails, "error", err, "handshake", handshakeInfo(up))
		}
		// Handshake success is the hard criterion: a WireGuard session whose
		// last handshake is older than RejectAfterTime cannot carry data any
		// more, whatever UDP reachability says. Such an uplink goes down on
		// the first failed probe instead of after failThreshold.
		lost := handshakeLost(up)
		if fails >= failThreshold || lost {
			wasHealthy := u.healthy.Swap(false)
			if wasHealthy {
				slog.Warn("health: uplink marked DOWN",
					"uplink", u.name,
					"failures", fails,
					"handshake", handshakeInfo(up))
				if cb != nil {
					cb(HealthEvent{Name: u.name, Healthy: false, Timestamp: time.Now()})
				}
			}
			up.maybeHeal(failThreshold)
		}
		return false
	}
	_ = c.Close()
	u.suspect.Store(false)

	rtt := time.Since(start)
	old := time.Duration(u.rttEWMA.Load())
	var newRTT time.Duration
	if old == 0 {
		newRTT = rtt
	} else {
		newRTT = time.Duration(0.8*float64(old) + 0.2*float64(rtt))
	}
	u.rttEWMA.Store(int64(newRTT))

	prevFails := u.fails.Swap(0)
	wasDown := !u.healthy.Swap(true)
	if !u.probed.Swap(true) {
		slog.Info("health: uplink up", "uplink", u.name, "rtt", rtt)
		return true // first success after start: not a failback
	}
	if wasDown {
		slog.Info("health: uplink recovered (failback ready)",
			"uplink", u.name,
			"previous_failures", prevFails,
			"rtt", rtt)
		if cb != nil {
			cb(HealthEvent{Name: u.name, Healthy: true, RTT: rtt, Timestamp: time.Now()})
		}
	}
	return true
}
