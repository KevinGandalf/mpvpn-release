package stack

import (
	"net/netip"
	"sync/atomic"

	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"

	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

const (
	// dialTotal bounds the whole connect, over all uplinks tried.
	dialTotal = 10 * time.Second
	// dialAttempt bounds one attempt while other uplinks are still left to
	// try. A healthy tunnel answers a SYN within a few RTTs; a dead one never
	// does, and waiting the full 10 s for it is what users see as a hang.
	// The budget is 3×RTT+1s (room for one SYN retransmit), clamped to
	// [dialAttemptMin, dialAttempt]; without an RTT yet it is dialAttempt.
	dialAttempt    = 3 * time.Second
	dialAttemptMin = 1500 * time.Millisecond
)

func attemptBudget(rtt time.Duration) time.Duration {
	if rtt <= 0 {
		return dialAttempt
	}
	b := 3*rtt + time.Second
	if b < dialAttemptMin {
		return dialAttemptMin
	}
	if b > dialAttempt {
		return dialAttempt
	}
	return b
}

// kicker is implemented by uplinks whose health check can be run right away
// (a failed connect is a strong hint the tunnel just died).
type kicker interface{ Kick() }

// dialTCP connects through the uplink the rules/balancer pick and, when that
// uplink cannot connect, through the next healthy one. A destination that
// actively refuses is final: another tunnel would get the same answer.
//
// On success the limiter slot of the returned uplink is held; the caller
// releases it when the flow ends.
func (i *Ingress) dialTCP(flow uplink.FlowKey, dst string) (net.Conn, uplink.Uplink, error) {
	first := i.pick(flow)
	if first != nil && first.Name() == uplink.DirectName {
		// direct has no failover to a tunnel (and none to itself)
		return dialFailover(first, func(map[string]bool) uplink.Uplink { return nil },
			func(map[string]bool) bool { return false }, dst, i.acquire, i.release)
	}
	return dialFailover(first, func(tried map[string]bool) uplink.Uplink {
		return i.pickExcluding(flow, tried)
	}, func(tried map[string]bool) bool { return i.hasOther(flow, tried) }, dst, i.acquire, i.release)
}

// DialProxy connects for a client of the web proxy (internal/webproxy) with the
// same rules, VLAN pools, failover and connection limits as a routed
// connection. release must be called when the connection has ended.
func (i *Ingress) DialProxy(src netip.Addr, domain string, dst netip.AddrPort) (c net.Conn, release func(), err error) {
	flow := uplink.FlowKey{Src: src, Dst: dst.Addr(), DstPort: dst.Port(), Proto: 6, Domain: domain}
	c, up, err := i.dialTCP(flow, dst.String())
	if err != nil {
		return nil, nil, err
	}
	return c, func() { i.release(up.Name()) }, nil
}

func (i *Ingress) acquire(name string) bool {
	return i.limiter == nil || i.limiter.Acquire(name)
}

func (i *Ingress) release(name string) {
	if i.limiter != nil {
		i.limiter.Release(name)
	}
}

// hasOther reports whether a healthy uplink not tried yet exists, without
// asking the balancer (which would advance its round-robin state).
func (i *Ingress) hasOther(flow uplink.FlowKey, tried map[string]bool) bool {
	ups, _ := vlan.Candidates(vlan.Current(), flow.Src, i.uplinks.Snapshot())
	for _, u := range ups {
		if !tried[u.Name()] && u.Healthy() {
			return true
		}
	}
	return false
}

// pickExcluding asks the balancer again with the uplinks already tried
// removed. Rules are not re-applied: a pinned uplink that cannot connect
// falls back to the balancer, as it does when it is marked down.
func (i *Ingress) pickExcluding(flow uplink.FlowKey, tried map[string]bool) uplink.Uplink {
	ups, _ := vlan.Candidates(vlan.Current(), flow.Src, i.uplinks.Snapshot())
	rest := make([]uplink.Uplink, 0, len(ups))
	for _, u := range ups {
		if !tried[u.Name()] {
			rest = append(rest, u)
		}
	}
	if len(rest) == 0 {
		return nil
	}
	up := i.balancer.Pick(preferTrusted(rest), flow)
	if up != nil {
		observe(flow.Src, up.Name())
	}
	return up
}

// suspecter is implemented by uplinks that know a connect just failed on them.
type suspecter interface{ Suspect() bool }

// preferTrusted drops suspect uplinks from the candidates while at least one
// healthy, non-suspect uplink remains, so new flows do not queue behind a
// tunnel that just failed a connect. With nothing else left, all stay in.
func preferTrusted(ups []uplink.Uplink) []uplink.Uplink {
	n := 0
	for _, u := range ups {
		if s, ok := u.(suspecter); (!ok || !s.Suspect()) && u.Healthy() {
			n++
		}
	}
	if n == 0 || n == len(ups) {
		return ups
	}
	out := make([]uplink.Uplink, 0, n)
	for _, u := range ups {
		if s, ok := u.(suspecter); !ok || !s.Suspect() {
			out = append(out, u)
		}
	}
	return out
}

func dialFailover(first uplink.Uplink, next func(tried map[string]bool) uplink.Uplink,
	hasOther func(tried map[string]bool) bool, dst string,
	acquire func(string) bool, release func(string)) (net.Conn, uplink.Uplink, error) {
	deadline := time.Now().Add(dialTotal)
	tried := map[string]bool{}
	up := first
	var lastErr error = errors.New("no healthy uplink")
	for up != nil {
		name := up.Name()
		tried[name] = true
		if !acquire(name) {
			lastErr = errors.New("connection limit reached on " + name)
			up = next(tried)
			continue
		}
		left := time.Until(deadline)
		if left <= 0 {
			release(name)
			break
		}
		// Only shorten the attempt when there is somewhere else to go.
		other := hasOther(tried)
		budget := left
		if a := attemptBudget(up.RTT()); other && budget > a {
			budget = a
		}
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		c, err := up.DialContext(ctx, "tcp", dst)
		cancel()
		if err == nil {
			return c, up, nil
		}
		release(name)
		lastErr = err
		if isRefused(err) {
			return nil, nil, err
		}
		if k, ok := up.(kicker); ok {
			k.Kick()
		}
		if !other {
			break
		}
		up = next(tried)
		if up != nil {
			slog.Debug("connect failed, trying next uplink", "uplink", name, "next", up.Name(), "dst", dst, "error", err)
		}
	}
	return nil, nil, lastErr
}

// isRefused reports a TCP RST from the destination. gVisor's gonet returns
// its own error text, not syscall.ECONNREFUSED.
func isRefused(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "refused")
}

// flowObserver is told which uplink each new client connection took (the
// client list of the Netzwerk page); nil = nobody listens.
var flowObserver atomic.Pointer[func(src netip.Addr, uplink string)]

// SetFlowObserver installs f (nil removes it).
func SetFlowObserver(f func(src netip.Addr, uplink string)) {
	if f == nil {
		flowObserver.Store(nil)
		return
	}
	flowObserver.Store(&f)
}

func observe(src netip.Addr, up string) {
	if f := flowObserver.Load(); f != nil && src.IsValid() {
		(*f)(src, up)
	}
}

// Pool restricts a service of the box itself to some uplinks.
type Pool struct {
	Uplinks  []string // names, empty = all VPN uplinks
	Ordered  bool     // the first healthy one of the list instead of balancing
	Fallback bool     // all of them down: any other VPN uplink
}

// DialPool connects to dst through an uplink of the pool and never past the
// VPN: rules are not asked, "direct" is not a member even when it is named,
// and without a healthy uplink the connect fails. src (may be invalid) only
// keeps a client on its uplink and names it in the client list.
func (i *Ingress) DialPool(src netip.Addr, dst netip.AddrPort, p Pool) (net.Conn, func(), error) {
	flow := uplink.FlowKey{Src: src, Dst: dst.Addr(), DstPort: dst.Port(), Proto: 6}
	next := func(tried map[string]bool) uplink.Uplink {
		var rest []uplink.Uplink
		for _, u := range poolMembers(i.uplinks.Snapshot(), p) {
			if !tried[u.Name()] {
				rest = append(rest, u)
			}
		}
		if len(rest) == 0 {
			return nil
		}
		rest = preferTrusted(rest)
		if p.Ordered && len(p.Uplinks) > 0 {
			return rest[0]
		}
		return i.balancer.Pick(rest, flow)
	}
	c, up, err := dialFailover(next(nil), next, func(tried map[string]bool) bool {
		for _, u := range poolMembers(i.uplinks.Snapshot(), p) {
			if !tried[u.Name()] {
				return true
			}
		}
		return false
	}, dst.String(), i.acquire, i.release)
	if err != nil {
		return nil, nil, err
	}
	observe(src, up.Name())
	return c, func() { i.release(up.Name()) }, nil
}

// poolMembers are the healthy VPN uplinks of the pool, in its order.
func poolMembers(all []uplink.Uplink, p Pool) []uplink.Uplink {
	var vpn []uplink.Uplink
	for _, u := range all {
		if u.Name() != uplink.DirectName && u.Healthy() {
			vpn = append(vpn, u)
		}
	}
	if len(p.Uplinks) == 0 {
		return vpn
	}
	var out []uplink.Uplink
	for _, n := range p.Uplinks {
		for _, u := range vpn {
			if u.Name() == n {
				out = append(out, u)
			}
		}
	}
	if len(out) == 0 && p.Fallback {
		return vpn
	}
	return out
}
