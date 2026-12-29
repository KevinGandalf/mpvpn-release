package dns

import (
	"strconv"

	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"

	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/balancer"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/rules"
	"github.com/KevinGandalf/mpvpn-Full/internal/sinkhole"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/miekg/dns"
)

type Handler struct {
	mu        sync.RWMutex
	local     string
	tunnelDNS string
	rules     *rules.Engine
	uplinks   *uplink.Set
	strategy  balancer.Strategy
	cache     *Cache
	hosts     *HostIndex
	inflight  chan struct{} // bounds concurrent upstream queries
	direct    *uplink.Direct
	local4    LocalNames
	blockDoH  atomic.Bool
	probes    probes // device leak test (probe.go)
	// noLog is the privacy ("No-Log") switch: when set, per-query identifying
	// debug lines (cache hits and similar) are suppressed. Error/warn logs are
	// never affected.
	noLog atomic.Bool
	// sink blocks names of ads and trackers (nil: never); see sinkhole.go.
	sink *sinkhole.Engine
	top  *Top
}

// Top returns the per-site query counts (Top-Domains overview), or nil when
// the Top-Domains statistics are switched off (then recording is a no-op and
// the HTTP report is empty).
func (h *Handler) Top() *Top {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.top
}

// SetTopEnabled switches the Top-Domains statistics on or off. When off the
// per-site counter is dropped so h.top.Add(...) becomes a no-op (Top.Add
// tolerates a nil receiver) and Top() returns nil, which the HTTP handler
// reports as an empty overview.
func (h *Handler) SetTopEnabled(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case on && h.top == nil:
		h.top = NewTop(5000)
	case !on && h.top != nil:
		h.top = nil
	}
}

// SetNoLog switches the No-Log query-logging suppression on or off.
func (h *Handler) SetNoLog(on bool) { h.noLog.Store(on) }

// providerDNS is implemented by uplinks whose provider has its own resolver
// (the DNS line of a wg-quick config). Queries through that uplink go to it:
// it is reachable only inside its own tunnel and answers with servers close
// to the exit.
type providerDNS interface{ DNSServer() string }

// LocalNames resolves host names of the local network (DHCP leases).
type LocalNames interface {
	Lookup(name string) (netip.Addr, bool)
	Domain() string
}

// SetLocalNames answers names of the local domain (nas.lan) from DHCP; they
// never go to an upstream resolver.
func (h *Handler) SetLocalNames(l LocalNames) {
	h.mu.Lock()
	h.local4 = l
	h.mu.Unlock()
}

// answerLocal answers A/AAAA/other queries for local names. It reports
// whether the query was handled.
func (h *Handler) answerLocal(client net.PacketConn, clientAddr net.Addr, q *dns.Msg, domain string) bool {
	h.mu.RLock()
	l := h.local4
	h.mu.RUnlock()
	if l == nil || len(q.Question) == 0 {
		return false
	}
	name := strings.ToLower(strings.TrimSuffix(domain, "."))
	suffix := "." + l.Domain()
	ip, ok := l.Lookup(name)
	if !ok && !strings.HasSuffix(name, suffix) {
		return false
	}
	r := new(dns.Msg)
	r.SetReply(q)
	r.Authoritative, r.RecursionAvailable = true, true
	switch {
	case !ok:
		r.Rcode = dns.RcodeNameError // unknown local name: stays local
	case q.Question[0].Qtype == dns.TypeA:
		r.Answer = append(r.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: ip.AsSlice()})
	}
	if out, err := r.Pack(); err == nil {
		_, _ = client.WriteTo(out, clientAddr)
	}
	return true
}

// SetDirect enables the "direct" (WAN) target for names whose rule or list
// points there; their queries go to its DNS servers, outside the tunnel.
func (h *Handler) SetDirect(d *uplink.Direct) {
	h.mu.Lock()
	h.direct = d
	h.mu.Unlock()
}

// maxInflight caps concurrent DNS queries in flight through the tunnel.
const maxInflight = 256

func New(cfg config.DNSConfig, r *rules.Engine, ups *uplink.Set, strat balancer.Strategy) *Handler {
	return &Handler{
		local:     cfg.Local,
		tunnelDNS: cfg.TunnelDNS,
		rules:     r,
		uplinks:   ups,
		strategy:  strat,
		cache:     NewCache(cfg.CacheSize, cfg.CacheTTL),
		hosts:     NewHostIndex(cfg.CacheSize * 4),
		inflight:  make(chan struct{}, maxInflight),
		top:       NewTop(5000),
	}
}

func (h *Handler) UpdateRules(r *rules.Engine) {
	h.mu.Lock()
	h.rules = r
	h.mu.Unlock()
}

func (h *Handler) UpdateConfig(cfg config.DNSConfig) {
	h.mu.Lock()
	h.local = cfg.Local
	h.tunnelDNS = cfg.TunnelDNS
	h.mu.Unlock()
}

func (h *Handler) UpdateStrategy(s balancer.Strategy) {
	h.mu.Lock()
	h.strategy = s
	h.mu.Unlock()
}

// TunnelDNS is the resolver queries are sent to through the tunnel.
func (h *Handler) TunnelDNS() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.tunnelDNS
}

func (h *Handler) LookupHost(ip netip.Addr) string {
	if h == nil || h.hosts == nil {
		return ""
	}
	return h.hosts.Lookup(ip)
}

// Serve binds dns.local and answers queries through the tunnel.
// An empty address is a no-op. The returned function stops the listener.
func (h *Handler) Serve(ctx context.Context) (func(), error) {
	if h == nil {
		return func() {}, nil
	}
	h.mu.RLock()
	local := h.local
	h.mu.RUnlock()
	if strings.TrimSpace(local) == "" {
		return func() {}, nil
	}
	pcs, addrs, err := listenDNS(local)
	if err != nil {
		return nil, fmt.Errorf("dns listen %s: %w", local, err)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-done:
		}
		for _, pc := range pcs {
			_ = pc.Close()
		}
	}()
	for _, pc := range pcs {
		go h.readLoop(pc)
	}
	slog.Info("dns: listening", "addr", strings.Join(addrs, ", "))
	return func() { close(done) }, nil
}

// listenDNS binds local. A wildcard address (gateway mode) that is partly
// taken – systemd-resolved holds 127.0.0.53:53 on Debian/Ubuntu – falls back
// to one listener per local IPv4 address (loopback and LAN) that is free.
func listenDNS(local string) ([]net.PacketConn, []string, error) {
	pc, err := net.ListenPacket("udp4", local)
	if err == nil {
		return []net.PacketConn{pc}, []string{local}, nil
	}
	host, port, serr := net.SplitHostPort(local)
	if serr != nil || !(host == "" || host == "0.0.0.0") || !errors.Is(err, syscall.EADDRINUSE) {
		return nil, nil, err
	}
	ifaddrs, ierr := net.InterfaceAddrs()
	if ierr != nil {
		return nil, nil, err
	}
	var pcs []net.PacketConn
	var addrs []string
	for _, a := range ifaddrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.To4() == nil {
			continue
		}
		addr := net.JoinHostPort(ipn.IP.String(), port)
		c, e := net.ListenPacket("udp4", addr)
		if e != nil {
			continue
		}
		pcs = append(pcs, c)
		addrs = append(addrs, addr)
	}
	if len(pcs) == 0 {
		return nil, nil, err
	}
	slog.Warn("dns: port "+port+" is partly taken (e.g. systemd-resolved on 127.0.0.53) – listening per address", "addrs", addrs)
	return pcs, addrs, nil
}

func (h *Handler) readLoop(pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		domain := ExtractDomain(pkt)
		var src netip.Addr
		if ua, ok := addr.(*net.UDPAddr); ok && ua.IP != nil {
			if ip, ok := netip.AddrFromSlice(ua.IP); ok {
				src = ip.Unmap()
			}
		}
		flow := uplink.FlowKey{Src: src, Proto: 17, DstPort: 53, Domain: domain}
		h.Dispatch(nil, pc, addr, pkt, domain, flow)
	}
}

// Dispatch answers a query in its own goroutine so one slow or lost upstream
// reply (up to 5s) does not hold up every query behind it. At most
// maxInflight queries run at once; beyond that Dispatch blocks (backpressure).
// wg, if set, tracks the query so the caller can wait before closing client.
func (h *Handler) Dispatch(wg *sync.WaitGroup, client net.PacketConn, clientAddr net.Addr, query []byte, domain string, flow uplink.FlowKey) {
	if h.inflight == nil {
		h.HandleUDP(client, clientAddr, query, domain, flow)
		return
	}
	h.inflight <- struct{}{}
	if wg != nil {
		wg.Add(1)
	}
	go func() {
		defer func() {
			<-h.inflight
			if wg != nil {
				wg.Done()
			}
		}()
		h.HandleUDP(client, clientAddr, query, domain, flow)
	}()
}

func (h *Handler) HandleUDP(client net.PacketConn, clientAddr net.Addr, query []byte, domain string, flow uplink.FlowKey) {
	h.mu.RLock()
	tunnelDNS := h.tunnelDNS
	rulesEng := h.rules
	ups := h.uplinks
	strat := h.strategy
	top := h.top
	h.mu.RUnlock()
	noLog := h.noLog.Load()

	msg := new(dns.Msg)
	if err := msg.Unpack(query); err == nil && len(msg.Question) > 0 {
		domain = strings.TrimSuffix(msg.Question[0].Name, ".")
	}
	if domain != "" && h.seenProbe(domain, clientAddr) {
		h.writeNXDomain(client, clientAddr, msg)
		return
	}
	if domain != "" && h.blockDoH.Load() && blockedDoH(domain) && clientIsLAN(clientAddr) {
		h.writeNXDomain(client, clientAddr, msg)
		top.Add(domain, "blocked")
		return
	}
	if domain != "" && h.answerLocal(client, clientAddr, msg, domain) {
		top.Add(domain, "local")
		return
	}
	if len(msg.Question) > 0 && msg.Question[0].Qtype == dns.TypeAAAA {
		// IPv6 is disabled on MPVPN hosts: answer "no AAAA records" right away
		// so clients go straight to IPv4 instead of trying IPv6 first.
		h.writeNoData(client, clientAddr, msg)
		return
	}

	// The blocker looks at the name, and below at the names an answer leads to.
	filter := h.sinkholeFor(clientAddr, flow.Src)
	if filter.blocks(msg, domain) {
		h.writeSinkhole(client, clientAddr, msg)
		top.Add(domain, "blocked")
		return
	}

	// A client in a VLAN with its own uplinks resolves only through them; its
	// answers are cached apart (they may come from another provider's
	// resolver and region).
	snapshot, vl := vlan.Candidates(vlan.Current(), flow.Src, ups.Snapshot())
	cacheKey := CacheKey(query)
	if cacheKey != "" && vl.Restricted() {
		cacheKey += "|vlan" + strconv.Itoa(vl.ID)
	}
	if cacheKey != "" {
		if cached := h.cache.Get(cacheKey); cached != nil {
			if len(cached) >= 2 && len(query) >= 2 {
				resp := make([]byte, len(cached))
				copy(resp, cached)
				resp[0] = query[0]
				resp[1] = query[1]
				if filter.blocksAnswer(msg, resp, domain) {
					h.writeSinkhole(client, clientAddr, msg)
					top.Add(domain, "blocked")
					return
				}
				_, _ = client.WriteTo(resp, clientAddr)
				h.rememberPacked(resp, domain)
				top.Add(domain, "cache")
				if !noLog {
					slog.Debug("dns: cache hit", "domain", domain)
				}
				return
			}
		}
	}

	direct := h.direct
	var dialer uplink.Uplink

	// The uplink a name goes through: a rule/list for the client flow or for
	// the name, else the balancer. "direct" resolves on the WAN.
	named := rulesEng.Match(flow)
	if named == "" && domain != "" {
		domainFlow := flow
		domainFlow.Domain = domain
		named = rulesEng.Match(domainFlow)
	}
	if !vl.Allows(named) {
		named = "" // rule outside the VLAN's uplinks
	}
	if vl.Restricted() && len(snapshot) == 0 {
		if !vl.Allows(uplink.DirectName) {
			slog.Warn("dns: the VLAN's uplinks are all down – query dropped", "vlan", vl.ID, "domain", domain)
			return
		}
		named = uplink.DirectName // a VLAN that goes out through the WAN only
	}
	target := tunnelDNS
	switch {
	case named == uplink.DirectName:
		if direct == nil {
			slog.Warn("dns: target direct is not available", "domain", domain)
			return
		}
		// UDP, DNS over TLS or DNS over HTTPS, out of the WAN.
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		resp, err := direct.Exchange(ctx, query)
		cancel()
		if err != nil {
			slog.Warn("dns: direct upstream failed", "domain", domain, "error", err)
			return
		}
		if cacheKey != "" {
			h.cache.Put(cacheKey, resp)
		}
		if filter.blocksAnswer(msg, resp, domain) {
			h.writeSinkhole(client, clientAddr, msg)
			top.Add(domain, "blocked")
			return
		}
		h.rememberPacked(resp, domain)
		top.Add(domain, uplink.DirectName)
		_, _ = client.WriteTo(resp, clientAddr)
		return
	case named != "":
		dialer = balancer.FindByName(snapshot, named)
	}
	if dialer == nil && tunnelDNS != "" && strat != nil {
		dialer = strat.Pick(snapshot, flow)
	}
	if dialer != nil {
		if p, ok := dialer.(providerDNS); ok && p.DNSServer() != "" {
			target = p.DNSServer()
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var conn net.Conn
	var err error
	if dialer != nil {
		conn, err = dialer.DialContext(ctx, "udp", target)
	} else {
		slog.Warn("dns: no healthy uplink for query", "domain", domain)
		return
	}
	if err != nil {
		slog.Warn("dns: tunnel dial failed", "target", target, "error", err)
		return
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return
	}
	response := buf[:n]

	if cacheKey != "" {
		h.cache.Put(cacheKey, response)
	}
	if filter.blocksAnswer(msg, response, domain) {
		h.writeSinkhole(client, clientAddr, msg)
		top.Add(domain, "blocked")
		return
	}
	h.rememberPacked(response, domain)
	top.Add(domain, dialer.Name())
	_, _ = client.WriteTo(response, clientAddr)
}

// writeNoData answers q with NOERROR and an empty answer section.
// writeNXDomain answers "this name does not exist".
func (h *Handler) writeNXDomain(client net.PacketConn, clientAddr net.Addr, q *dns.Msg) {
	r := new(dns.Msg)
	r.SetRcode(q, dns.RcodeNameError)
	r.RecursionAvailable = true
	if out, err := r.Pack(); err == nil {
		_, _ = client.WriteTo(out, clientAddr)
	}
}

func (h *Handler) writeNoData(client net.PacketConn, clientAddr net.Addr, q *dns.Msg) {
	r := new(dns.Msg)
	r.SetReply(q)
	r.RecursionAvailable = true
	if out, err := r.Pack(); err == nil {
		_, _ = client.WriteTo(out, clientAddr)
	}
}

func (h *Handler) rememberPacked(response []byte, domain string) {
	msg := new(dns.Msg)
	if err := msg.Unpack(response); err != nil {
		return
	}
	if domain == "" && len(msg.Question) > 0 {
		domain = strings.TrimSuffix(msg.Question[0].Name, ".")
	}
	var ips []netip.Addr
	ttl := 5 * time.Minute
	for _, rr := range msg.Answer {
		hdrTTL := time.Duration(rr.Header().Ttl) * time.Second
		if hdrTTL > 0 && hdrTTL < ttl {
			ttl = hdrTTL
		}
		switch a := rr.(type) {
		case *dns.A:
			if ip, ok := netip.AddrFromSlice(a.A); ok {
				ips = append(ips, ip)
			}
		case *dns.AAAA:
			if ip, ok := netip.AddrFromSlice(a.AAAA); ok {
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) > 0 {
		h.hosts.Remember(domain, ips, ttl)
	}
}

func (h *Handler) CacheSize() int {
	return h.cache.Size()
}

func ExtractDomain(query []byte) string {
	msg := new(dns.Msg)
	if err := msg.Unpack(query); err == nil && len(msg.Question) > 0 {
		return strings.TrimSuffix(msg.Question[0].Name, ".")
	}
	return extractDomainManual(query)
}

func extractDomainManual(query []byte) string {
	if len(query) < 17 {
		return ""
	}
	i := 12
	var parts []string
	for i < len(query) {
		l := int(query[i])
		if l == 0 {
			break
		}
		if l&0xC0 == 0xC0 {
			break
		}
		i++
		if i+l > len(query) {
			return ""
		}
		parts = append(parts, string(query[i:i+l]))
		i += l
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ".")
}
