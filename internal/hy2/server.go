package hy2

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/tlsutil"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/acme/autocert"
)

// Options of the server.
type Options struct {
	// Listen is the UDP address of the QUIC listener, e.g. ":443".
	Listen string
	// HTTPS also serves the masquerade website over TCP on the same port
	// (with an Alt-Svc header that announces HTTP/3, like a normal site).
	// Needed for the ACME certificate (TLS-ALPN-01 on TCP 443).
	HTTPS bool
	// Domain gets a Let's Encrypt certificate; empty = self-signed (the
	// clients then need the pin from Fingerprint).
	Domain string
	// CacheDir keeps the ACME account/certificates or the self-signed pair.
	CacheDir string
	// Masquerade: what everyone without a valid login sees – "" (a built-in
	// page), a directory of static files, or an http(s) URL that is
	// reverse-proxied (the most convincing: a real website).
	Masquerade string
	// Auth checks a password and returns the device name.
	Auth func(password string) (device string, ok bool)
	// AllowLAN lets devices connect to private addresses (the LAN);
	// loopback, link-local and multicast are always refused.
	AllowLAN bool
	// Mark is set as SO_MARK on the listening sockets (0 = none).
	Mark uint32
	// Dialer for the outgoing connections (tests); default: plain sockets,
	// which in capture mode go into the MPVPN tunnel.
	Dialer *net.Dialer
	// Resolver for host names (tests); default net.DefaultResolver.
	Resolver      *net.Resolver
	allowLoopback bool // tests only
}

// DeviceStatus is what the admin UI shows per device.
type DeviceStatus struct {
	LastSeen time.Time `json:"last_seen"`
	Remote   string    `json:"remote,omitempty"`
	Active   int       `json:"active"`
}

// Server is a running Hysteria2-compatible server.
type Server struct {
	o       Options
	ln      *quic.Listener
	pc      net.PacketConn
	tcp     *http.Server
	tcpLn   net.Listener
	h3      *http3.Server
	mask    http.Handler
	fp      string
	closed  atomic.Bool
	wg      sync.WaitGroup
	mu      sync.Mutex
	devices map[string]*DeviceStatus
	conns   map[*quic.Conn]struct{}
	states  sync.Map // *quic.Conn → *connState
}

type ctxKey struct{}

type connState struct {
	authed atomic.Bool
	device atomic.Value // string
}

// Start listens and serves in the background.
func Start(o Options) (*Server, error) {
	if o.Auth == nil {
		return nil, errors.New("hy2: no Auth")
	}
	if o.Listen == "" {
		o.Listen = ":443"
	}
	if o.Dialer == nil {
		o.Dialer = &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	s := &Server{o: o, devices: map[string]*DeviceStatus{}, conns: map[*quic.Conn]struct{}{}}
	s.mask = s.masquerade()
	tcpConf, quicConf, err := s.tlsConfigs()
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: s.control}
	s.pc, err = lc.ListenPacket(context.Background(), "udp4", o.Listen)
	if err != nil {
		return nil, fmt.Errorf("hy2: UDP %s: %w", o.Listen, err)
	}
	s.ln, err = quic.Listen(s.pc, quicConf, &quic.Config{
		EnableDatagrams:      true,
		MaxIdleTimeout:       60 * time.Second,
		KeepAlivePeriod:      0,
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIncomingStreams:   1024,
	})
	if err != nil {
		s.pc.Close()
		return nil, err
	}
	s.h3 = &http3.Server{
		Handler: http.HandlerFunc(s.serveH3),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			v, _ := s.states.Load(c)
			return context.WithValue(ctx, ctxKey{}, v)
		},
	}
	if o.HTTPS {
		s.tcpLn, err = lc.Listen(context.Background(), "tcp4", o.Listen)
		if err != nil {
			s.ln.Close()
			s.pc.Close()
			return nil, fmt.Errorf("hy2: TCP %s: %w", o.Listen, err)
		}
		port := portOf(s.pc.LocalAddr())
		s.tcp = &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Alt-Svc", `h3=":`+port+`"; ma=86400`)
				s.mask.ServeHTTP(w, r)
			}),
			TLSConfig:         tcpConf,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			ErrorLog:          nil,
		}
		s.wg.Go(func() { _ = s.tcp.ServeTLS(s.tcpLn, "", "") })
	}
	s.wg.Go(s.acceptLoop)
	slog.Info("http3 access: listening", "udp", s.pc.LocalAddr().String(), "https", o.HTTPS, "domain", o.Domain, "masquerade", maskKind(o.Masquerade))
	return s, nil
}

func maskKind(m string) string {
	switch {
	case m == "":
		return "built-in page"
	case strings.HasPrefix(m, "http://") || strings.HasPrefix(m, "https://"):
		return "proxy " + m
	default:
		return "directory"
	}
}

func portOf(a net.Addr) string {
	_, p, _ := net.SplitHostPort(a.String())
	return p
}

// Addr is the UDP address the server listens on.
func (s *Server) Addr() net.Addr { return s.pc.LocalAddr() }

// TCPAddr is the TCP address of the HTTPS masquerade (nil without HTTPS).
func (s *Server) TCPAddr() net.Addr {
	if s.tcpLn == nil {
		return nil
	}
	return s.tcpLn.Addr()
}

// Fingerprint is the SHA-256 of the self-signed certificate (hex) for the
// clients' pin; "" with an ACME certificate.
func (s *Server) Fingerprint() string { return s.fp }

// Close stops the server and drops all connections.
func (s *Server) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	s.mu.Lock()
	for c := range s.conns {
		_ = c.CloseWithError(0, "")
	}
	s.mu.Unlock()
	_ = s.ln.Close()
	_ = s.pc.Close()
	if s.tcp != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.tcp.Shutdown(ctx)
		cancel()
	}
	s.wg.Wait()
	slog.Info("http3 access: stopped")
	return nil
}

// Devices reports the last login and the open connections per device.
func (s *Server) Devices() map[string]DeviceStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]DeviceStatus, len(s.devices))
	for k, v := range s.devices {
		out[k] = *v
	}
	return out
}

func (s *Server) control(network, address string, c syscall.RawConn) error {
	if s.o.Mark == 0 {
		return nil
	}
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(s.o.Mark))
	})
	if err != nil {
		return err
	}
	if serr != nil {
		slog.Warn("http3 access: SO_MARK not set", "error", serr)
	}
	return nil
}

// tlsConfigs: ACME (TLS-ALPN-01 on the TCP listener) or self-signed.
func (s *Server) tlsConfigs() (tcp, q *tls.Config, err error) {
	dir := s.o.CacheDir
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "mpvpn-h3")
	}
	if s.o.Domain != "" {
		m := &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(s.o.Domain), Cache: autocert.DirCache(filepath.Join(dir, "acme"))}
		tcp = m.TLSConfig()
		tcp.MinVersion = tls.VersionTLS12
		q = &tls.Config{GetCertificate: m.GetCertificate, MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}}
		if !s.o.HTTPS {
			slog.Warn("http3 access: ACME needs TCP 443 (https: true) – the certificate cannot be issued without it")
		}
		return tcp, q, nil
	}
	certFile, keyFile := filepath.Join(dir, "h3-cert.pem"), filepath.Join(dir, "h3-key.pem")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		var cp, kp []byte
		cert, cp, kp, err = tlsutil.GenerateSelfSigned()
		if err != nil {
			return nil, nil, err
		}
		if os.MkdirAll(dir, 0o700) == nil {
			if werr := tlsutil.WritePair(certFile, keyFile, cp, kp); werr != nil {
				slog.Warn("http3 access: cannot keep the certificate – the pin changes on restart", "error", werr)
			}
		}
	}
	sum := sha256.Sum256(cert.Certificate[0])
	s.fp = hex.EncodeToString(sum[:])
	tcp = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	q = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}}
	return tcp, q, nil
}

func (s *Server) acceptLoop() {
	for {
		c, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Go(func() {
			s.handleConn(c)
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
		})
	}
}

// handleConn serves one QUIC connection: HTTP/3 until the client has logged
// in, then Hysteria TCP streams (first bytes 0x44 0x01 = varint 0x401) and
// UDP datagrams. Requests without a login always go to the masquerade.
func (s *Server) handleConn(c *quic.Conn) {
	st := &connState{}
	s.states.Store(c, st)
	defer s.states.Delete(c)
	raw, err := s.h3.NewRawServerConn(c)
	if err != nil {
		_ = c.CloseWithError(0, "")
		return
	}
	go func() {
		for {
			us, err := c.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go raw.HandleUnidirectionalStream(us)
		}
	}()
	udpStarted := false
	var udp *udpRelay
	defer func() {
		if udp != nil {
			udp.close()
		}
		if d, _ := st.device.Load().(string); d != "" {
			s.mu.Lock()
			if ds := s.devices[d]; ds != nil && ds.Active > 0 {
				ds.Active--
			}
			s.mu.Unlock()
		}
	}()
	for {
		str, err := c.AcceptStream(context.Background())
		if err != nil {
			return
		}
		if st.authed.Load() {
			if !udpStarted {
				udpStarted = true
				udp = newUDPRelay(s, c)
				go udp.run()
			}
			_ = str.SetReadDeadline(time.Now().Add(15 * time.Second))
			var pk [2]byte
			if n, _ := str.Peek(pk[:]); n == 2 && pk[0] == 0x44 && pk[1] == 0x01 {
				_ = str.SetReadDeadline(time.Time{})
				go s.handleTCP(str)
				continue
			}
			_ = str.SetReadDeadline(time.Time{})
		}
		go raw.HandleRequestStream(str)
	}
}

// serveH3 is the HTTP/3 handler: the login of a client, everything else is
// the masquerade.
func (s *Server) serveH3(w http.ResponseWriter, r *http.Request) {
	st, _ := r.Context().Value(ctxKey{}).(*connState)
	if st != nil && r.Method == http.MethodPost && r.URL.Path == "/auth" && r.Host == "hysteria" {
		if dev, ok := s.o.Auth(r.Header.Get("Hysteria-Auth")); ok {
			if !st.authed.Swap(true) {
				st.device.Store(dev)
				s.mu.Lock()
				ds := s.devices[dev]
				if ds == nil {
					ds = &DeviceStatus{}
					s.devices[dev] = ds
				}
				ds.LastSeen, ds.Remote = time.Now(), r.RemoteAddr
				ds.Active++
				s.mu.Unlock()
				slog.Info("http3 access: device logged in", "device", dev)
			}
			w.Header().Set("Hysteria-UDP", "true")
			w.Header().Set("Hysteria-CC-RX", "auto")
			w.Header().Set("Hysteria-Padding", string(padding(64, 512)))
			w.WriteHeader(statusAuthOK)
			return
		}
	}
	s.mask.ServeHTTP(w, r)
}

func (s *Server) handleTCP(str *quic.Stream) {
	defer str.Close()
	br := bufio.NewReaderSize(str, 4096)
	if _, err := readVarint(br); err != nil { // 0x401, peeked before
		str.CancelRead(0)
		return
	}
	addr, err := readTCPRequest(br)
	if err != nil {
		str.CancelRead(0)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	out, err := s.dial(ctx, "tcp4", addr)
	cancel()
	if err != nil {
		_, _ = str.Write(tcpResponse(false, err.Error()))
		return
	}
	defer out.Close()
	if _, err := str.Write(tcpResponse(true, "")); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(out, br) // buffered rest of the request, then the stream
		if tc, ok := out.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		close(done)
	}()
	_, _ = io.Copy(str, out)
	_ = str.Close()
	str.CancelRead(0)
	<-done
}

// resolve turns host:port into an allowed IPv4 address (MPVPN has no IPv6).
func (s *Server) resolve(ctx context.Context, hostport string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return netip.AddrPort{}, err
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return netip.AddrPort{}, fmt.Errorf("bad port %q", port)
	}
	var ips []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{a.Unmap()}
	} else {
		ips, err = s.o.Resolver.LookupNetIP(ctx, "ip4", host)
		if err != nil {
			return netip.AddrPort{}, err
		}
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if s.allowed(ip) {
			return netip.AddrPortFrom(ip, uint16(p)), nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("%s: no allowed IPv4 address", host)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func (s *Server) allowed(ip netip.Addr) bool {
	if s.o.allowLoopback && ip.IsLoopback() {
		return true
	}
	if !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	if ip.IsPrivate() || cgnat.Contains(ip) {
		return s.o.AllowLAN
	}
	return true
}

func (s *Server) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	ap, err := s.resolve(ctx, addr)
	if err != nil {
		return nil, err
	}
	return s.o.Dialer.DialContext(ctx, network, ap.String())
}

// masquerade builds what everyone without a login gets.
func (s *Server) masquerade() http.Handler {
	m := strings.TrimSpace(s.o.Masquerade)
	if strings.HasPrefix(m, "http://") || strings.HasPrefix(m, "https://") {
		if u, err := url.Parse(m); err == nil && u.Host != "" {
			rp := &httputil.ReverseProxy{
				Rewrite: func(pr *httputil.ProxyRequest) {
					pr.SetURL(u)
					pr.Out.Host = u.Host
					pr.Out.Header.Del("X-Forwarded-For")
				},
				ErrorLog: nil,
				ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
					w.WriteHeader(http.StatusBadGateway)
				},
			}
			return rp
		}
		slog.Warn("http3 access: masquerade URL invalid – using the built-in page", "masquerade", m)
	} else if m != "" {
		if st, err := os.Stat(m); err == nil && st.IsDir() {
			return http.FileServer(http.Dir(m))
		}
		slog.Warn("http3 access: masquerade directory not found – using the built-in page", "masquerade", m)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, builtinPage)
	})
}

const builtinPage = `<!doctype html><html lang="de"><head><meta charset="utf-8"><title>Willkommen</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#333}</style></head>
<body><h1>Willkommen</h1><p>Diese Seite befindet sich im Aufbau.</p></body></html>
`

// PinFromCache is the pin of the self-signed certificate kept in dir ("" if
// there is none yet), for tools that run beside the server (the shell).
func PinFromCache(dir string) string {
	c, err := tls.LoadX509KeyPair(filepath.Join(dir, "h3-cert.pem"), filepath.Join(dir, "h3-key.pem"))
	if err != nil || len(c.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(c.Certificate[0])
	return hex.EncodeToString(sum[:])
}
