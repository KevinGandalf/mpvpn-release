package dns

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ProbeDomain is the domain of the device leak test: the test page on a LAN
// device looks up <n>.<token>.leaktest.mpvpn.internal. A name that arrives
// here proves that the device's DNS goes through MPVPN; one that does not
// went to another resolver. The names are answered with NXDOMAIN and never
// leave the box. docs/leak-schutz.md.
const ProbeDomain = "leaktest.mpvpn.internal"

const (
	probeTTL = 2 * time.Minute
	probeMax = 64
)

type probe struct {
	at    time.Time
	names map[string]bool
	from  netip.Addr
}

type probes struct {
	mu sync.Mutex
	m  map[string]*probe
}

// ExpectProbe registers a test token (lower case).
func (h *Handler) ExpectProbe(token string) {
	p := &h.probes
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]*probe{}
	}
	oldest := ""
	for k, v := range p.m {
		if time.Since(v.at) > probeTTL {
			delete(p.m, k)
		} else if oldest == "" || v.at.Before(p.m[oldest].at) {
			oldest = k
		}
	}
	if len(p.m) >= probeMax {
		delete(p.m, oldest)
	}
	p.m[token] = &probe{at: time.Now(), names: map[string]bool{}}
}

// TakeProbe ends a test: how many of its names arrived and from which
// address the last one came. ok is false for an unknown or expired token.
func (h *Handler) TakeProbe(token string) (seen int, from netip.Addr, ok bool) {
	p := &h.probes
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.m[token]
	delete(p.m, token)
	if v == nil || time.Since(v.at) > probeTTL {
		return 0, netip.Addr{}, false
	}
	return len(v.names), v.from, true
}

// seenProbe reports whether name belongs to the leak test and notes it.
func (h *Handler) seenProbe(name string, client net.Addr) bool {
	name = strings.ToLower(name)
	rest, ok := strings.CutSuffix(name, "."+ProbeDomain)
	if !ok {
		return name == ProbeDomain
	}
	n, token, _ := strings.Cut(rest, ".")
	p := &h.probes
	p.mu.Lock()
	defer p.mu.Unlock()
	if v := p.m[token]; v != nil && len(n) == 1 {
		v.names[n] = true
		if ap, err := netip.ParseAddrPort(client.String()); err == nil {
			v.from = ap.Addr().Unmap()
		}
	}
	return true
}
