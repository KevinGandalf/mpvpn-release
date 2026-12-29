// Package webproxy is MPVPN's own web proxy for the devices of the LAN and
// the VLANs (docs/proxy.md). HTTP requests are forwarded and may be answered
// from a cache in RAM; HTTPS and everything else goes through CONNECT tunnels
// that are never decrypted. Every connection takes the uplink the device
// would get without the proxy: device rules, domain rules, VLAN pools,
// failover and DNS blocks apply. The proxy never connects to local addresses,
// so it is no way around VLAN isolation or into the box.
package webproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
	"github.com/KevinGandalf/mpvpn-Full/internal/proxy"
)

// Backend is what the proxy needs from the rest of MPVPN.
type Backend struct {
	// Resolve looks a name up as the client src would.
	Resolve func(ctx context.Context, src netip.Addr, host string) ([]netip.Addr, error)
	// Dial connects for src through the uplink the rules pick; host is the
	// requested name ("" for a bare address).
	Dial func(src netip.Addr, host string, dst netip.AddrPort) (net.Conn, func(), error)
	// Network names the network of a client: "lan" or its VLAN ID.
	Network func(src netip.Addr) string
	// Scope separates clients whose answers must not be shared in the cache
	// (VLANs with their own uplinks).
	Scope func(src netip.Addr) string
	// Deny refuses further destinations (nil = none).
	Deny func(dst netip.AddrPort) bool
	// Domains are the local domains, reached without the proxy.
	Domains func() []string
	// Global counts the traffic of the box (nil = not counted).
	Global *metrics.Counter
}

// Options are the settings in force.
type Options struct {
	Proxy       config.ProxyConfig
	NoLog       bool          // no per-device counters, no cache
	IdleTimeout time.Duration // silent tunnels are closed (default 5m)
	// PortUsedBy names another service of this host that owns the port, so
	// the proxy cannot take it away from it after a reboot ("" = free).
	PortUsedBy string
}

const (
	maxPerClient  = 512  // parallel requests and tunnels of one device
	maxClients    = 1024 // devices with counters or connections
	clientForget  = 24 * time.Hour
	transportIdle = 30 * time.Second
	maxAddrs      = 3         // addresses of a name that are tried
	maxConns      = 1024      // open connections of one device, idle ones included
	maxConnsAll   = 16384     // of all devices: leaves file descriptors for the VPN
	maxHeader     = 256 << 10 // of an answer
)

type settings struct {
	Options
	ports []config.PortRange
}

// Server is the proxy; Apply starts, changes and stops it.
type Server struct {
	b     Backend
	cache *cache
	rp    *httputil.ReverseProxy
	set   atomic.Pointer[settings]

	applyMu sync.Mutex
	ln      net.Listener
	srv     *http.Server
	port    int

	mu      sync.Mutex
	err     string
	clients map[netip.Addr]*client
	jobs    map[*job]struct{} // what is running

	requests, tunnels, hits, refused atomic.Uint64
	bytes, cacheBytes                atomic.Uint64
	active                           atomic.Int64
}

// job is a running request or tunnel; stop ends it at once.
type job struct {
	src  netip.Addr
	stop func()
}

// client is one device: its connections and, unless no-log is on, counters.
type client struct {
	tr       *http.Transport
	active   int
	seen     time.Time
	requests uint64
	refused  uint64
}

// New creates a stopped proxy.
func New(b Backend) *Server {
	s := &Server{b: b, cache: newCache(), clients: map[netip.Addr]*client{}, jobs: map[*job]struct{}{}}
	s.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery // pass on as sent
			pr.Out.Header.Del("Proxy-Authorization")
		},
		Transport:     roundTripper{s},
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0), // would name visited servers
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if r.Context().Err() != nil {
				err = errConnect // given up or stopped: never an empty 200
			}
			s.fail(w, r, err)
		},
	}
	return s
}

// memLimit caps the cache at an eighth of the box's memory.
var memLimit = func() int64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 1 << 40
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemTotal:" {
			if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				return kb * 1024 / 8
			}
		}
	}
	return 1 << 40
}

// Apply installs the settings. On an error the proxy is stopped and Status
// shows why.
func (s *Server) Apply(o Options) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	o.Proxy = o.Proxy.WithDefaults()
	ports, err := config.ParsePortRanges(o.Proxy.Ports)
	if err == nil {
		err = o.Proxy.Validate()
	}
	if err != nil {
		s.stop()
		s.setErr(err)
		return err
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = 5 * time.Minute
	}
	old := s.set.Swap(&settings{Options: o, ports: ports})
	if o.NoLog || !o.Proxy.Enabled || (old != nil && old.Proxy.CacheSizeMB(old.NoLog) != o.Proxy.CacheSizeMB(o.NoLog)) {
		s.cache.purge()
	}
	if !o.Proxy.Enabled {
		s.stop()
		s.cache.resize(0) // an answer still on its way must not be kept
		s.setErr(nil)
		return nil
	}
	if o.PortUsedBy != "" {
		s.stop()
		s.cache.resize(0)
		err := fmt.Errorf("proxy: cannot listen on port %d: used by %s", o.Proxy.Port, o.PortUsedBy)
		s.setErr(err)
		return err
	}
	s.cache.resize(min(int64(o.Proxy.CacheSizeMB(o.NoLog))<<20, memLimit()))
	if o.NoLog {
		s.forget()
	}
	s.drop(func(src netip.Addr) bool { return !s.allowed(src) })
	s.mu.Lock()
	for _, c := range s.clients {
		c.tr.CloseIdleConnections() // rules or uplinks may have changed
	}
	s.mu.Unlock()
	if s.ln != nil && s.port == o.Proxy.Port {
		return nil
	}
	s.stop()
	// IPv4 only, like everything on an MPVPN host
	ln, err := net.Listen("tcp4", ":"+strconv.Itoa(o.Proxy.Port))
	if err != nil {
		err = fmt.Errorf("proxy: cannot listen on port %d: %w", o.Proxy.Port, err)
		s.setErr(err)
		return err
	}
	s.setErr(nil)
	s.start(ln, o.Proxy.Port)
	slog.Info("proxy: listening", "port", o.Proxy.Port, "cache_mb", o.Proxy.CacheSizeMB(o.NoLog), "dhcp", o.Proxy.DHCP)
	return nil
}

func (s *Server) start(ln net.Listener, port int) {
	s.ln, s.port = ln, port
	s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 128 << 10,
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug)}
	go func(srv *http.Server, ln net.Listener) {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("proxy: stopped", "error", err)
		}
	}(s.srv, &limitListener{Listener: ln, open: map[netip.Addr]int{}})
}

func (s *Server) stop() {
	if s.srv != nil {
		_ = s.srv.Close()
		s.srv, s.ln, s.port = nil, nil, 0
		slog.Info("proxy: off")
	}
	s.drop(func(netip.Addr) bool { return true })
	s.mu.Lock()
	for a, c := range s.clients {
		c.tr.CloseIdleConnections()
		delete(s.clients, a)
	}
	s.mu.Unlock()
}

// Close stops the proxy and empties the cache.
func (s *Server) Close() {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.set.Store(&settings{}) // off: also for what is just being connected
	s.stop()
	s.cache.resize(0)
}

// Purge empties the cache.
func (s *Server) Purge() { s.cache.purge() }

func (s *Server) setErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = ""
	if err != nil {
		s.err = err.Error()
	}
}

// forget resets the per-device counters (no-log).
func (s *Server) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for a, c := range s.clients {
		if c.active == 0 {
			c.tr.CloseIdleConnections()
			delete(s.clients, a)
			continue
		}
		c.requests, c.refused = 0, 0
	}
}

// track registers a running request or tunnel; done must be called at its end.
// ok is false when the device may not use the proxy any more: settings are
// stored before jobs are dropped, so nothing slips through in between.
func (s *Server) track(src netip.Addr, stop func()) (done func(), ok bool) {
	j := &job{src, stop}
	s.mu.Lock()
	s.jobs[j] = struct{}{}
	s.mu.Unlock()
	return func() { s.mu.Lock(); delete(s.jobs, j); s.mu.Unlock() }, s.allowed(src)
}

func (s *Server) drop(match func(netip.Addr) bool) {
	var victims []*job
	s.mu.Lock()
	for j := range s.jobs {
		if match(j.src) {
			victims = append(victims, j)
		}
	}
	s.mu.Unlock()
	for _, j := range victims {
		j.stop()
	}
}

// limitListener bounds the open connections per device and in total: idle ones
// cost file descriptors, which the whole VPN on this box needs.
type limitListener struct {
	net.Listener
	mu   sync.Mutex
	open map[netip.Addr]int
	all  int
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		tc, ok := c.(*net.TCPConn)
		ap, perr := netip.ParseAddrPort(c.RemoteAddr().String())
		if !ok || perr != nil {
			_ = c.Close()
			continue
		}
		a := ap.Addr().Unmap()
		l.mu.Lock()
		full := l.open[a] >= maxConns || l.all >= maxConnsAll
		if !full {
			l.open[a]++
			l.all++
		}
		l.mu.Unlock()
		if full {
			_ = c.Close()
			continue
		}
		return &limitedConn{TCPConn: tc, done: func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.all--
			if l.open[a]--; l.open[a] <= 0 {
				delete(l.open, a)
			}
		}}, nil
	}
}

type limitedConn struct {
	*net.TCPConn
	once sync.Once
	done func()
}

func (c *limitedConn) Close() error { c.once.Do(c.done); return c.TCPConn.Close() }

// allowed: devices of the served networks and the box itself.
func (s *Server) allowed(src netip.Addr) bool {
	set := s.set.Load()
	if set == nil || !(src.IsPrivate() || src.IsLoopback()) {
		return false
	}
	return set.Proxy.Serves(s.b.Network(src))
}

// --- requests ---------------------------------------------------------------

type ctxKey struct{}

// target is what one request is about; it travels in the context.
type target struct {
	src   netip.Addr
	host  string // name, "" for a bare address
	port  uint16
	addrs []netip.Addr
	tr    *http.Transport
}

type refusal struct {
	code   int
	en, de string
}

func (r *refusal) Error() string { return r.en }

var (
	errNetwork = &refusal{http.StatusForbidden, "this device's network may not use the proxy", "das Netz dieses Geräts darf den Proxy nicht benutzen"}
	errBusy    = &refusal{http.StatusTooManyRequests, "too many connections from this device", "zu viele Verbindungen von diesem Gerät"}
	errTarget  = &refusal{http.StatusBadRequest, "not a valid address", "keine gültige Adresse"}
	errPort    = &refusal{http.StatusForbidden, "this port is not allowed through the proxy", "dieser Port ist über den Proxy nicht erlaubt"}
	errLocal   = &refusal{http.StatusForbidden, "local addresses are not reachable through the proxy – open them directly", "lokale Adressen sind über den Proxy nicht erreichbar – bitte direkt öffnen"}
	errDenied  = &refusal{http.StatusForbidden, "this address is blocked", "diese Adresse ist gesperrt"}
	errName    = &refusal{http.StatusBadGateway, "the name does not exist, is blocked or could not be resolved", "der Name existiert nicht, ist gesperrt oder konnte nicht aufgelöst werden"}
	errConnect = &refusal{http.StatusBadGateway, "no connection to the server", "keine Verbindung zum Server"}
)

// fail answers with a short text page and counts refusals.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	var ref *refusal
	if !errors.As(err, &ref) {
		ref = errConnect
	}
	if ref != errConnect {
		s.refused.Add(1)
		if src, ok := clientAddr(r); ok {
			s.countRefused(src)
		}
	}
	m := ref.en
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Accept-Language")), "de") {
		m = ref.de
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(ref.code)
	_, _ = fmt.Fprintf(w, "MPVPN proxy: %s\n", m)
}

func clientAddr(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	return ap.Addr().Unmap(), err == nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	src, ok := clientAddr(r)
	if !ok || !s.allowed(src) {
		s.fail(w, r, errNetwork)
		return
	}
	if r.Method != http.MethodConnect && !r.URL.IsAbs() {
		s.local(w, r)
		return
	}
	c := s.enter(src)
	if c == nil {
		s.fail(w, r, errBusy)
		return
	}
	defer s.leave(c)
	s.requests.Add(1)

	hostport := r.Host
	if r.Method != http.MethodConnect {
		if r.URL.Scheme != "http" {
			s.fail(w, r, errTarget)
			return
		}
		if hostport = r.URL.Host; r.URL.Port() == "" {
			hostport = net.JoinHostPort(r.URL.Hostname(), "80")
		}
	}
	t, err := s.check(r.Context(), src, hostport)
	if err != nil {
		if r.Context().Err() == nil { // else the device gave up
			s.fail(w, r, err)
		}
		return
	}
	t.tr = c.tr
	if r.Method == http.MethodConnect {
		s.connect(w, r, t)
		return
	}
	// Cancelling ends a download and an upgraded (WebSocket) connection.
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), ctxKey{}, t))
	defer cancel()
	done, ok := s.track(src, cancel)
	defer done()
	if !ok {
		s.fail(w, r, errNetwork)
		return
	}
	s.rp.ServeHTTP(&countingWriter{ResponseWriter: w, n: &s.bytes}, r.WithContext(ctx))
}

// local serves the PAC file; the proxy has no other pages.
func (s *Server) local(w http.ResponseWriter, r *http.Request) {
	la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok || (r.URL.Path != "/proxy.pac" && r.URL.Path != "/wpad.dat") || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		http.Error(w, "MPVPN proxy – configuration: /proxy.pac", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write([]byte(pacFile(la.String(), s.b.Domains())))
}

// check parses and resolves the destination and refuses what the proxy must
// not reach.
func (s *Server) check(ctx context.Context, src netip.Addr, hostport string) (*target, error) {
	set := s.set.Load()
	host, p, err := net.SplitHostPort(hostport)
	port, perr := strconv.ParseUint(p, 10, 16)
	if err != nil || perr != nil || port == 0 || host == "" {
		return nil, errTarget
	}
	t := &target{src: src, port: uint16(port)}
	inRange := false
	for _, r := range set.ports {
		inRange = inRange || (t.port >= r.From && t.port <= r.To)
	}
	if !inRange {
		return nil, errPort
	}
	if a, err := netip.ParseAddr(host); err == nil {
		t.addrs = []netip.Addr{a.Unmap()}
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if !validName(host) {
			return nil, errTarget
		}
		t.host = host
		if t.addrs, err = s.b.Resolve(ctx, src, host); err != nil {
			return nil, errName
		}
	}
	// Checked on the addresses that are dialled later, so a name that
	// changes its answer (DNS rebinding) gains nothing.
	var good []netip.Addr
	reason := errLocal
	for _, a := range t.addrs {
		switch {
		case a.IsUnspecified() && t.host != "":
			reason = errName // a blocker's answer
		case !public(a):
		case s.b.Deny != nil && s.b.Deny(netip.AddrPortFrom(a, t.port)):
			reason = errDenied
		default:
			good = append(good, a)
		}
	}
	if len(good) == 0 {
		return nil, reason
	}
	t.addrs = good[:min(len(good), maxAddrs)]
	return t, nil
}

var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier NAT, tailnets
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// public: an IPv4 address in the internet.
func public(a netip.Addr) bool {
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func validName(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

func (s *Server) dial(t *target) (net.Conn, func(), error) {
	for _, a := range t.addrs {
		c, release, err := s.b.Dial(t.src, t.host, netip.AddrPortFrom(a, t.port))
		if err == nil {
			return c, release, nil
		}
	}
	return nil, nil, errConnect // without details: they would name the server
}

// connect is the CONNECT method: a tunnel, used for all HTTPS.
func (s *Server) connect(w http.ResponseWriter, r *http.Request, t *target) {
	up, release, err := s.dial(t)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer release()
	defer up.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		s.fail(w, r, errConnect)
		return
	}
	raw, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Time{})
	done, ok := s.track(t.src, func() { _ = raw.Close() })
	defer done()
	if !ok { // switched off meanwhile
		return
	}
	if _, err := raw.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	s.tunnels.Add(1)
	if g := s.b.Global; g != nil {
		g.AddRequest()
		g.IncActive()
		defer g.DecActive()
	}
	proxy.SpliceTCP(&tunnelConn{Conn: raw, r: buf.Reader, n: &s.bytes}, up, s.b.Global, s.set.Load().IdleTimeout)
}

// tunnelConn first returns what the HTTP server had already read.
type tunnelConn struct {
	net.Conn
	r *bufio.Reader
	n *atomic.Uint64
}

func (c *tunnelConn) Read(p []byte) (int, error) {
	if c.r != nil {
		if c.r.Buffered() > 0 {
			return c.r.Read(p[:min(len(p), c.r.Buffered())])
		}
		c.r = nil
	}
	return c.Conn.Read(p)
}

func (c *tunnelConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.n.Add(uint64(max(n, 0)))
	return n, err
}

func (c *tunnelConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// countingWriter counts what devices receive over plain HTTP.
type countingWriter struct {
	http.ResponseWriter
	n *atomic.Uint64
}

func (w *countingWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.n.Add(uint64(max(n, 0)))
	return n, err
}
func (w *countingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// roundTripper sends a request through the cache and the device's own
// connections. Devices never share a connection: it belongs to an uplink that
// was chosen for one of them.
type roundTripper struct{ s *Server }

func (rt roundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	t, _ := r.Context().Value(ctxKey{}).(*target)
	if t == nil {
		return nil, errTarget
	}
	key := rt.s.b.Scope(t.src) + " " + cacheURL(r.URL)
	resp, hit, err := rt.s.cache.roundTrip(key, r, t.tr)
	if hit {
		rt.s.hits.Add(1)
		rt.s.cacheBytes.Add(uint64(max(resp.ContentLength, 0)))
	}
	return resp, err
}

func cacheURL(u *url.URL) string {
	c := *u
	c.Fragment, c.RawFragment, c.Host = "", "", strings.ToLower(u.Host)
	return c.String()
}

func (s *Server) newTransport(src netip.Addr) *http.Transport {
	return &http.Transport{
		Proxy:                  nil,
		DisableCompression:     true, // pass bodies on as they are
		MaxIdleConnsPerHost:    4,
		MaxIdleConns:           32,
		IdleConnTimeout:        transportIdle,
		ResponseHeaderTimeout:  2 * time.Minute,
		MaxResponseHeaderBytes: maxHeader,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			t, _ := ctx.Value(ctxKey{}).(*target)
			if t == nil {
				var err error
				if t, err = s.check(ctx, src, addr); err != nil {
					return nil, err
				}
			}
			c, release, err := s.dial(t)
			if err != nil {
				return nil, err
			}
			if g := s.b.Global; g != nil {
				g.AddRequest()
				g.IncActive()
			}
			return &upstreamConn{Conn: c, g: s.b.Global, release: release}, nil
		},
	}
}

// upstreamConn counts traffic and frees the uplink's connection slot.
type upstreamConn struct {
	net.Conn
	g       *metrics.Counter
	release func()
	once    sync.Once
}

func (c *upstreamConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if c.g != nil {
		c.g.AddIn(n)
	}
	return n, err
}

func (c *upstreamConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.g != nil {
		c.g.AddOut(n)
	}
	return n, err
}

func (c *upstreamConn) Close() error {
	c.once.Do(func() {
		c.release()
		if c.g != nil {
			c.g.DecActive()
		}
	})
	return c.Conn.Close()
}

// --- devices ----------------------------------------------------------------

func (s *Server) enter(src netip.Addr) *client {
	noLog := s.set.Load().NoLog
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.clients[src]
	if c == nil {
		if !s.makeRoom() {
			return nil
		}
		c = &client{tr: s.newTransport(src)}
		s.clients[src] = c
	}
	if c.active >= maxPerClient {
		return nil
	}
	c.active++
	c.seen = time.Now()
	if !noLog {
		c.requests++
	}
	s.active.Add(1)
	return c
}

func (s *Server) leave(c *client) {
	s.mu.Lock()
	c.active--
	s.mu.Unlock()
	s.active.Add(-1)
}

// makeRoom forgets devices not seen for a day and, when the table is full,
// the one idle for longest.
func (s *Server) makeRoom() bool {
	var oldest netip.Addr
	for a, c := range s.clients {
		if c.active > 0 {
			continue
		}
		if time.Since(c.seen) > clientForget {
			c.tr.CloseIdleConnections()
			delete(s.clients, a)
		} else if !oldest.IsValid() || c.seen.Before(s.clients[oldest].seen) {
			oldest = a
		}
	}
	if len(s.clients) < maxClients {
		return true
	}
	if !oldest.IsValid() {
		return false
	}
	s.clients[oldest].tr.CloseIdleConnections()
	delete(s.clients, oldest)
	return true
}

func (s *Server) countRefused(src netip.Addr) {
	if set := s.set.Load(); set == nil || set.NoLog {
		return
	}
	s.mu.Lock()
	if c := s.clients[src]; c != nil {
		c.refused++
	}
	s.mu.Unlock()
}

// --- status -----------------------------------------------------------------

// ClientStatus is one device in the admin UI.
type ClientStatus struct {
	IP       string    `json:"ip"`
	Network  string    `json:"network"`
	Requests uint64    `json:"requests"`
	Refused  uint64    `json:"refused"`
	Active   int       `json:"active"`
	Seen     time.Time `json:"seen"`
}

// Status is the state for the admin UI; it names no visited sites.
type Status struct {
	Running      bool           `json:"running"`
	Port         int            `json:"port"`
	Error        string         `json:"error,omitempty"`
	NoLog        bool           `json:"no_log"`
	Active       int64          `json:"active"`
	Requests     uint64         `json:"requests"`
	Tunnels      uint64         `json:"tunnels"`
	Refused      uint64         `json:"refused"`
	Bytes        uint64         `json:"bytes"`
	CacheHits    uint64         `json:"cache_hits"`
	CacheBytes   uint64         `json:"cache_bytes"` // answered from the cache
	CacheSize    int64          `json:"cache_size"`
	CacheMax     int64          `json:"cache_max"`
	CacheEntries int            `json:"cache_entries"`
	Clients      []ClientStatus `json:"clients"`
}

// Status reports the running state and the counters since the start.
func (s *Server) Status() Status {
	s.applyMu.Lock()
	st := Status{Running: s.ln != nil, Port: s.port}
	s.applyMu.Unlock()
	st.Active, st.Requests, st.Tunnels, st.Refused = s.active.Load(), s.requests.Load(), s.tunnels.Load(), s.refused.Load()
	st.Bytes, st.CacheHits, st.CacheBytes = s.bytes.Load(), s.hits.Load(), s.cacheBytes.Load()
	st.CacheSize, st.CacheMax, st.CacheEntries = s.cache.stats()
	st.Clients = []ClientStatus{}
	set := s.set.Load()
	st.NoLog = set != nil && set.NoLog
	s.mu.Lock()
	defer s.mu.Unlock()
	st.Error = s.err
	if st.NoLog {
		return st
	}
	for a, c := range s.clients {
		st.Clients = append(st.Clients, ClientStatus{IP: a.String(), Network: s.b.Network(a), Requests: c.requests, Refused: c.refused, Active: c.active, Seen: c.seen.UTC()})
	}
	sort.Slice(st.Clients, func(i, j int) bool {
		if st.Clients[i].Requests != st.Clients[j].Requests {
			return st.Clients[i].Requests > st.Clients[j].Requests
		}
		return st.Clients[i].IP < st.Clients[j].IP
	})
	return st
}
