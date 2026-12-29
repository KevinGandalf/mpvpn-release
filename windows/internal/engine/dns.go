package engine

import (
	"context"
	"errors"
	"hash/fnv"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/sinkhole"
	"github.com/KevinGandalf/mpvpn-win/internal/core/uplink"
	"github.com/KevinGandalf/mpvpn-win/internal/split"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// ProbeDomain is used by the leak test: names below it never leave the PC. One
// that arrives here proves that the program asking uses MPVPN's DNS.
const ProbeDomain = "leaktest.mpvpn.internal"

const (
	fallbackDNS = "1.1.1.1:53" // through the tunnel, for files without DNS
	dnsTry      = 2 * time.Second
	dnsIdle     = 5 * time.Second
	siteMax     = 20000
	probeTTL    = 2 * time.Minute
)

// DNS answers the PC's queries through the tunnels.
type DNS struct {
	e *Engine

	mu     sync.Mutex
	sites  map[netip.Addr]site // server address → website
	probes map[string]*probe

	// LocalSuffix is the domain of the home network (from the router).
	LocalSuffix atomic.Pointer[string]

	// Blocker is the ad blocker (nil: none).
	Blocker atomic.Pointer[sinkhole.Engine]

	queries, failed atomic.Uint64
}

type site struct {
	key  netip.Addr
	name string // as it was looked up last
}

type probe struct {
	at    time.Time
	names map[string]bool
}

func newDNS(e *Engine) *DNS {
	return &DNS{e: e, sites: map[netip.Addr]site{}, probes: map[string]*probe{}}
}

// Stats returns the number of queries and how many got no answer.
func (d *DNS) Stats() (queries, failed uint64) { return d.queries.Load(), d.failed.Load() }

// siteKey stands for the website behind dst: all addresses of example.com,
// www.example.com and cdn.example.com share one key, so a login does not see
// the PC jump between addresses. An address nobody looked up is its own site.
func (d *DNS) siteKey(dst netip.Addr) netip.Addr {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s, ok := d.sites[dst]; ok {
		return s.key
	}
	return dst
}

// hostOf is the name dst was looked up with ("" = nobody did).
func (d *DNS) hostOf(dst netip.Addr) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sites[dst].name
}

func siteOf(name string) netip.Addr {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if s, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		name = s
	}
	h := fnv.New128a()
	io.WriteString(h, name)
	return netip.AddrFrom16([16]byte(h.Sum(nil)))
}

func (d *DNS) learn(name string, resp []byte) {
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil || p.SkipAllQuestions() != nil {
		return
	}
	key := siteOf(name)
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			return
		}
		if h.Type != dnsmessage.TypeA {
			if p.SkipAnswer() != nil {
				return
			}
			continue
		}
		a, err := p.AResource()
		if err != nil {
			return
		}
		d.mu.Lock()
		if len(d.sites) >= siteMax {
			clear(d.sites)
		}
		d.sites[netip.AddrFrom4(a.A)] = site{key, name}
		d.mu.Unlock()
	}
}

func (d *DNS) serveUDP(c *gonet.UDPConn) {
	defer c.Close()
	var wg sync.WaitGroup
	defer wg.Wait() // answers on their way
	buf := make([]byte, 4096)
	for {
		c.SetReadDeadline(time.Now().Add(dnsIdle))
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := d.answer(q); r != nil {
				c.WriteTo(r, from)
			}
		}()
	}
}

// answer returns the reply to one query, nil for garbage.
func (d *DNS) answer(q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response {
		return nil
	}
	qs, err := p.Question()
	if err != nil {
		return nil
	}
	d.queries.Add(1)
	name := strings.TrimSuffix(strings.ToLower(qs.Name.String()), ".")
	if name == ProbeDomain || strings.HasSuffix(name, "."+ProbeDomain) {
		d.sawProbe(name)
		return reply(h, qs, dnsmessage.RCodeNameError)
	}
	f := d.filter()
	if !d.isLocal(name) {
		if r := f.query(h, qs, name); r != nil {
			return r
		}
	}
	if qs.Type == dnsmessage.TypeAAAA {
		return reply(h, qs, dnsmessage.RCodeSuccess) // no IPv6 in the tunnels
	}
	var r []byte
	if d.isLocal(name) {
		r = d.local(q)
	} else if s := d.split(name); s.Direct {
		// The own line's resolver knows the servers near this line.
		r = f.answer(h, qs, name, d.local(q))
	} else {
		r = f.answer(h, qs, name, d.tunnel(q, s.Tunnel))
	}
	if r == nil {
		d.failed.Add(1)
		return reply(h, qs, dnsmessage.RCodeServerFailure)
	}
	d.learn(name, r)
	return r
}

func reply(h dnsmessage.Header, q dnsmessage.Question, rc dnsmessage.RCode) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true, RCode: rc,
	})
	if b.StartQuestions() != nil || b.Question(q) != nil {
		return nil
	}
	m, err := b.Finish()
	if err != nil {
		return nil
	}
	return m
}

// localSuffixes are names only the own network knows; the router answers them.
var localSuffixes = []string{
	"local", "lan", "home", "home.arpa", "fritz.box", "speedport.ip", "internal",
	"10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa",
}

func (d *DNS) isLocal(name string) bool {
	if !strings.Contains(name, ".") {
		return true
	}
	under := func(s string) bool { return name == s || strings.HasSuffix(name, "."+s) }
	for _, s := range localSuffixes {
		if under(s) {
			return true
		}
	}
	for i := 16; i < 32; i++ {
		if under(itoa(i) + ".172.in-addr.arpa") {
			return true
		}
	}
	s := d.LocalSuffix.Load()
	// Only a private-looking domain: a provider's real domain as suffix must
	// not send its public names past the tunnels.
	return s != nil && *s != "" && under(strings.ToLower(*s)) && !isPublic(*s)
}

func itoa(i int) string { return string([]byte{byte('0' + i/10), byte('0' + i%10)}) }

func isPublic(domain string) bool {
	_, icann := publicsuffix.PublicSuffix(strings.ToLower(domain))
	return icann
}

func (d *DNS) local(q []byte) []byte {
	s := uplink.PhysicalDNSServer()
	if s == "" {
		return nil
	}
	return exchange(uplink.DialPhysical, s, q)
}

func serverOf(u uplink.Uplink) string {
	if s, ok := u.(interface{ DNSServer() string }); ok && s.DNSServer() != "" {
		return s.DNSServer()
	}
	return fallbackDNS
}

func (d *DNS) split(name string) split.Decision {
	if d.e == nil {
		return split.Decision{}
	}
	return d.e.Split.Load().Name(name)
}

// tunnel asks the resolver of the fastest tunnel, then of the others; first is
// the tunnel a rule asks for.
func (d *DNS) tunnel(q []byte, first string) []byte {
	tried := map[string]bool{}
	for range 3 {
		u := d.e.ups.Get(first)
		if u == nil || !u.Healthy() || tried[first] {
			u = d.next(tried)
		}
		if u == nil {
			return nil
		}
		tried[u.Name()] = true
		if r := exchange(u.DialContext, serverOf(u), q); r != nil {
			return r
		}
	}
	return nil
}

func (d *DNS) next(tried map[string]bool) uplink.Uplink {
	var best uplink.Uplink
	for _, u := range d.e.ups.Snapshot() {
		if u.Healthy() && !tried[u.Name()] && (best == nil || u.RTT() < best.RTT()) {
			best = u
		}
	}
	return best
}

// dialTCP connects to a tunnel's resolver (large answers).
func (d *DNS) dialTCP() (net.Conn, error) {
	tried := map[string]bool{}
	for {
		u := d.next(tried)
		if u == nil {
			return nil, errNoTunnel
		}
		tried[u.Name()] = true
		ctx, cancel := context.WithTimeout(context.Background(), dialAttempt)
		c, err := u.DialContext(ctx, "tcp", serverOf(u))
		cancel()
		if err == nil {
			return c, nil
		}
	}
}

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func exchange(dial dialFunc, server string, q []byte) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTry)
	defer cancel()
	c, err := dial(ctx, "udp", server)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(dnsTry))
	if _, err := c.Write(q); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil
		}
		if n >= 12 && buf[0] == q[0] && buf[1] == q[1] && buf[2]&0x80 != 0 {
			return append([]byte(nil), buf[:n]...)
		}
	}
}

// ExpectProbe registers a leak test.
func (d *DNS) ExpectProbe(token string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, p := range d.probes {
		if time.Since(p.at) > probeTTL {
			delete(d.probes, k)
		}
	}
	d.probes[token] = &probe{at: time.Now(), names: map[string]bool{}}
}

// TakeProbe ends it: how many different names arrived.
func (d *DNS) TakeProbe(token string) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.probes[token]
	delete(d.probes, token)
	if p == nil {
		return 0, errors.New("Test abgelaufen, bitte erneut starten")
	}
	return len(p.names), nil
}

func (d *DNS) sawProbe(name string) {
	rest := strings.TrimSuffix(name, "."+ProbeDomain)
	n, token, _ := strings.Cut(rest, ".")
	d.mu.Lock()
	defer d.mu.Unlock()
	if p := d.probes[token]; p != nil && len(n) == 1 {
		p.names[n] = true
	}
}
