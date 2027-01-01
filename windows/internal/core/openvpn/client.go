package openvpn

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Options tune a connection; zero values are sensible defaults.
type Options struct {
	// Dialer opens the outer UDP/TCP connection to the server (MPVPN marks
	// these sockets so they bypass its own routing). nil: net.Dialer.
	Dialer func(ctx context.Context, network, addr string) (net.Conn, error)
	// HandshakeTimeout bounds TLS + key exchange + PUSH_REPLY (default 30 s).
	HandshakeTimeout time.Duration
	// RenegotiateAfter starts a new data channel key this often (default 1 h
	// with jitter, like OpenVPN's reneg-sec); servers usually do it first.
	RenegotiateAfter time.Duration
	// OnPacket receives every IP packet from the tunnel. The slice is only
	// valid during the call.
	OnPacket func(ip []byte)
	Logger   *slog.Logger
	// RequirePQ allows only a post-quantum (hybrid ML-KEM) TLS key exchange:
	// without it the connection fails instead of falling back.
	RequirePQ bool
	// NoKeyExport derives data keys with OpenVPN's PRF even when the server
	// supports TLS keying material export (for tests and old servers).
	NoKeyExport bool
}

// Pushed is what the server assigned (PUSH_REPLY).
type Pushed struct {
	LocalIP  netip.Addr
	Prefix   netip.Prefix // tunnel network (topology subnet), or /32
	Gateway  netip.Addr   // route-gateway, if pushed
	DNS      []netip.Addr
	Cipher   string
	PeerID   int32 // -1: none (P_DATA_V1)
	Ping     time.Duration
	Restart  time.Duration
	EKM      bool // keys from TLS keying material export
	MTU      int  // tun-mtu, if pushed
	Raw      string
	Remote   Remote
	Compress bool   // server framed data with a compression byte (stub)
	Group    string // TLS key exchange group of the current key ("X25519MLKEM768")
	PQ       bool   // that group is post-quantum (hybrid)
}

// Session is one connection to an OpenVPN server.
type Session struct {
	cfg    *Config
	opts   Options
	log    *slog.Logger
	remote Remote
	conn   net.Conn
	tcp    bool
	frag   *fragmenter // "fragment N" (UDP only), nil: off
	wmu    sync.Mutex  // serialises writes to conn
	wrap   wrapper

	local, peer sessionID
	peerKnown   atomic.Bool

	mu       sync.Mutex
	states   map[byte]*keyState
	keys     *dataKeys // sending
	oldKeys  *dataKeys // still accepted for receiving after a renegotiation
	nextKey  byte
	renegAt  time.Time
	pushed   Pushed
	cipher   string
	lastRecv atomic.Int64

	done    chan struct{}
	errOnce sync.Once
	err     error
	stats   struct{ in, out atomic.Uint64 }
}

// Dial connects to the first reachable remote of the profile, completes the
// handshake and returns once the server has pushed its configuration and the
// data channel is ready.
func Dial(ctx context.Context, cfg *Config, opts Options) (*Session, error) {
	if opts.HandshakeTimeout == 0 {
		opts.HandshakeTimeout = 30 * time.Second
	}
	if opts.RenegotiateAfter == 0 {
		opts.RenegotiateAfter = time.Hour
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	remotes := append([]Remote(nil), cfg.Remotes...)
	if cfg.RemoteRandom {
		for i := len(remotes) - 1; i > 0; i-- {
			var b [1]byte
			_, _ = rand.Read(b[:])
			j := int(b[0]) % (i + 1)
			remotes[i], remotes[j] = remotes[j], remotes[i]
		}
	}
	var errs []error
	for _, r := range remotes {
		s, err := dialRemote(ctx, cfg, opts, r)
		if err == nil {
			return s, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", r, err))
		if ctx.Err() != nil || errors.Is(err, ErrAuthFailed) {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// ErrAuthFailed: the server rejected user name / password or certificate.
var ErrAuthFailed = errors.New("authentication failed")

func dialRemote(ctx context.Context, cfg *Config, opts Options, r Remote) (*Session, error) {
	hctx, cancel := context.WithTimeout(ctx, opts.HandshakeTimeout)
	defer cancel()
	dial := opts.Dialer
	if dial == nil {
		d := &net.Dialer{}
		dial = d.DialContext
	}
	network := "udp4"
	if r.Proto == "tcp" {
		network = "tcp4"
	}
	target := net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	var conn net.Conn
	var err error
	if cfg.Proxy != nil && r.Proto == "tcp" {
		conn, err = dialViaProxy(hctx, cfg.Proxy, dial, target)
	} else {
		conn, err = dial(hctx, network, target)
	}
	if err != nil {
		return nil, err
	}
	w, err := newWrapper(cfg)
	if err != nil {
		conn.Close()
		return nil, err
	}
	s := &Session{cfg: cfg, opts: opts, log: opts.Logger, remote: r, conn: conn, tcp: r.Proto == "tcp", wrap: w,
		states: map[byte]*keyState{}, done: make(chan struct{}), nextKey: 1}
	s.pushed.PeerID = -1
	if cfg.Fragment > 0 && !s.tcp {
		s.frag = newFragmenter(cfg.Fragment)
	}
	if _, err := rand.Read(s.local[:]); err != nil {
		conn.Close()
		return nil, err
	}
	s.lastRecv.Store(time.Now().UnixNano())
	go s.readLoop()
	go s.timerLoop()

	err = s.handshake(hctx)
	if err != nil {
		s.fail(err)
		s.Close()
		if hctx.Err() != nil && ctx.Err() == nil && !errors.Is(err, ErrAuthFailed) {
			return nil, fmt.Errorf("handshake timed out (%w)", err)
		}
		return nil, err
	}
	return s, nil
}

// handshake: hard reset, TLS, key method 2, PUSH_REQUEST → PUSH_REPLY.
func (s *Session) handshake(ctx context.Context) error {
	ks := s.newKeyState(0)
	reset := byte(opHardResetClientV2)
	if s.cfg.TLSCryptV2 != nil {
		reset = opHardResetClientV3
	}
	if err := ks.sendMsg(reset, nil); err != nil {
		return err
	}
	// Like OpenVPN's own client, start TLS only after the server answered
	// the reset and got our acknowledgement: servers with the stateless
	// handshake (2.6) drop control data that arrives before that.
	if err := ks.waitReset(ctx); err != nil {
		return err
	}
	tc, km, err := s.negotiate(ctx, ks, true)
	if err != nil {
		return err
	}
	// configuration
	br := km.reader
	if _, err := tc.Write([]byte("PUSH_REQUEST\x00")); err != nil {
		return err
	}
	var reply strings.Builder
	retry := time.NewTicker(5 * time.Second)
	defer retry.Stop()
	msgs := make(chan string, 4)
	errc := make(chan error, 1)
	go func() {
		for {
			m, err := br.ReadString(0)
			if err != nil {
				errc <- err
				return
			}
			msgs <- strings.TrimRight(m, "\x00")
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errc:
			return fmt.Errorf("control channel: %w", err)
		case <-retry.C:
			_, _ = tc.Write([]byte("PUSH_REQUEST\x00"))
		case m := <-msgs:
			switch {
			case strings.HasPrefix(m, "PUSH_REPLY"):
				body := strings.TrimPrefix(strings.TrimPrefix(m, "PUSH_REPLY"), ",")
				cont := false
				if strings.HasSuffix(body, ",push-continuation 2") {
					body = strings.TrimSuffix(body, ",push-continuation 2")
					cont = true
				} else {
					body = strings.TrimSuffix(body, ",push-continuation 1")
				}
				if reply.Len() > 0 {
					reply.WriteByte(',')
				}
				reply.WriteString(body)
				if cont {
					continue
				}
				if err := s.applyPush(reply.String(), km); err != nil {
					return err
				}
				_ = km.transport.SetDeadline(time.Time{})
				go s.controlLoop(ks, msgs, errc)
				return nil
			case strings.HasPrefix(m, "AUTH_FAILED"):
				return fmt.Errorf("%w: %s", ErrAuthFailed, strings.TrimPrefix(strings.TrimPrefix(m, "AUTH_FAILED"), ","))
			case strings.HasPrefix(m, "RESTART"), strings.HasPrefix(m, "HALT"):
				return fmt.Errorf("server: %s", m)
			default:
				s.log.Debug("openvpn: control message", "msg", m)
			}
		}
	}
}

// km2 is the result of a key method 2 exchange.
type km2 struct {
	tls       *tls.Conn
	reader    *bufio.Reader
	preMaster [48]byte
	cRand1    [32]byte
	cRand2    [32]byte
	sRand1    [32]byte
	sRand2    [32]byte
	keyID     byte
	options   string
	transport *tlsTransport
}

// negotiate runs TLS and the key method 2 exchange on a key state.
func (s *Session) negotiate(ctx context.Context, ks *keyState, initial bool) (*tls.Conn, *km2, error) {
	tt := &tlsTransport{ks: ks}
	tcfg, err := s.tlsConfig()
	if err != nil {
		return nil, nil, err
	}
	tc := tls.Client(tt, tcfg)
	if dl, ok := ctx.Deadline(); ok {
		_ = tt.SetDeadline(dl)
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		if s.opts.RequirePQ {
			// servers without ML-KEM usually just drop the handshake
			return nil, nil, fmt.Errorf("TLS: post-quantum required, but the server did not complete a X25519MLKEM768 handshake (it probably does not offer it): %w", err)
		}
		return nil, nil, fmt.Errorf("TLS: %w", err)
	}
	g := tc.ConnectionState().CurveID
	if s.opts.RequirePQ && !IsPQ(g) {
		return nil, nil, fmt.Errorf("TLS: key exchange %s is not post-quantum, required for this uplink", GroupName(g))
	}
	s.mu.Lock()
	s.pushed.Group, s.pushed.PQ = GroupName(g), IsPQ(g)
	s.mu.Unlock()
	k := &km2{tls: tc, keyID: ks.keyID, transport: tt}
	for _, b := range [][]byte{k.preMaster[:], k.cRand1[:], k.cRand2[:]} {
		if _, err := rand.Read(b); err != nil {
			return nil, nil, err
		}
	}
	msg := []byte{0, 0, 0, 0, 2}
	msg = append(msg, k.preMaster[:]...)
	msg = append(msg, k.cRand1[:]...)
	msg = append(msg, k.cRand2[:]...)
	msg = appendString(msg, s.optionString())
	if s.cfg.AuthUserPass {
		msg = appendString(msg, s.cfg.Username)
		msg = appendString(msg, s.cfg.Password)
	} else {
		msg = appendString(msg, "")
		msg = appendString(msg, "")
	}
	msg = appendString(msg, s.peerInfo())
	if _, err := tc.Write(msg); err != nil {
		return nil, nil, err
	}
	br := bufio.NewReader(tc)
	k.reader = br
	var head [5]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return nil, nil, fmt.Errorf("key exchange: %w", err)
	}
	if binary.BigEndian.Uint32(head[:4]) != 0 || head[4] != 2 {
		return nil, nil, errors.New("key exchange: server does not speak key method 2")
	}
	if _, err := io.ReadFull(br, k.sRand1[:]); err != nil {
		return nil, nil, err
	}
	if _, err := io.ReadFull(br, k.sRand2[:]); err != nil {
		return nil, nil, err
	}
	opt, err := readString(br)
	if err != nil {
		return nil, nil, fmt.Errorf("key exchange: %w", err)
	}
	k.options = opt
	if !initial {
		if err := s.installKeys(k); err != nil {
			return nil, nil, err
		}
		_ = tt.SetDeadline(time.Time{})
	}
	return tc, k, nil
}

func appendString(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s)+1))
	b = append(b, s...)
	return append(b, 0)
}

func readString(r *bufio.Reader) (string, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n == 0 {
		return "", nil
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\x00"), nil
}

func (s *Session) optionString() string {
	proto := "UDPv4"
	if s.tcp {
		proto = "TCPv4_CLIENT"
	}
	return "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto " + proto + ",cipher " + s.fallbackCipher() + ",auth " + s.optionAuth() + ",keysize 256,key-method 2,tls-client"
}

func (s *Session) fallbackCipher() string {
	if s.cfg.Fallback != "" {
		return s.cfg.Fallback
	}
	return s.cfg.Ciphers[0]
}

// optionAuth is the "auth" of the options string: the digest for CBC, none
// for AEAD ciphers.
func (s *Session) optionAuth() string {
	if isCBC(s.fallbackCipher()) {
		return s.cfg.Auth
	}
	return "[null-digest]"
}

func (s *Session) peerInfo() string {
	// IV_PROTO: 2 data v2 (peer id), 4 request push, 8 TLS key export
	proto := 14
	if s.opts.NoKeyExport {
		proto = 6
	}
	return "IV_VER=2.6.0\nIV_PLAT=linux\nIV_PROTO=" + strconv.Itoa(proto) + "\nIV_NCP=2\nIV_CIPHERS=" + strings.Join(s.cfg.Ciphers, ":") + "\nIV_MTU=1600\nIV_GUI_VER=MPVPN\n"
}

func (s *Session) tlsConfig() (*tls.Config, error) {
	c := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // checked in VerifyConnection: against <ca>, no host name
		VerifyConnection:   s.verifyServer,
	}
	if s.cfg.TLSVersionMin == "1.3" {
		c.MinVersion = tls.VersionTLS13
	}
	if len(s.cfg.TLSGroups) > 0 {
		c.CurvePreferences = s.cfg.TLSGroups
	}
	if s.opts.RequirePQ {
		// hybrid groups exist in TLS 1.3 only
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	if s.cfg.Cert != nil {
		pair, err := tls.X509KeyPair(s.cfg.Cert, s.cfg.Key)
		if err != nil {
			return nil, fmt.Errorf("client certificate: %w", err)
		}
		c.Certificates = []tls.Certificate{pair}
	}
	return c, nil
}

func (s *Session) verifyServer(st tls.ConnectionState) error {
	if len(st.PeerCertificates) == 0 {
		return errors.New("server sent no certificate")
	}
	leaf := st.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: s.cfg.CA, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("server certificate: %w", err)
	}
	// The provider's CA also signs the certificates of its customers. None of
	// them may pose as the server: with remote-cert-tls the certificate has to
	// say "server" (like OpenVPN, Go's Verify lets one without any usage
	// pass), otherwise it must at least not be a pure client certificate.
	server := slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny)
	if !server && (s.cfg.RemoteCertTLS == "server" || slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth)) {
		return errors.New("server certificate: not issued for a server (extended key usage)")
	}
	if n := s.cfg.VerifyX509Name; n != "" {
		cn := leaf.Subject.CommonName
		ok := false
		switch s.cfg.VerifyX509Type {
		case "name":
			ok = cn == n
		case "name-prefix":
			ok = strings.HasPrefix(cn, n)
		default: // "subject": compare the whole subject, as OpenVPN prints it
			ok = subjectMatches(leaf, n)
		}
		if !ok {
			return fmt.Errorf("server certificate %q does not match verify-x509-name %q", cn, n)
		}
	}
	return nil
}

// subjectMatches compares a subject in OpenVPN's "C=DE, O=x, CN=y" form.
func subjectMatches(c *x509.Certificate, want string) bool {
	norm := func(s string) string {
		var parts []string
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				parts = append(parts, strings.ReplaceAll(p, " = ", "="))
			}
		}
		return strings.Join(parts, ",")
	}
	var have []string
	for _, a := range c.Subject.Names {
		have = append(have, oidShort(a.Type.String())+"="+fmt.Sprint(a.Value))
	}
	return norm(strings.Join(have, ",")) == norm(want) || c.Subject.CommonName == want
}

func oidShort(oid string) string {
	switch oid {
	case "2.5.4.3":
		return "CN"
	case "2.5.4.6":
		return "C"
	case "2.5.4.7":
		return "L"
	case "2.5.4.8":
		return "ST"
	case "2.5.4.10":
		return "O"
	case "2.5.4.11":
		return "OU"
	case "1.2.840.113549.1.9.1":
		return "emailAddress"
	}
	return oid
}

// applyPush reads PUSH_REPLY and switches the data channel on.
func (s *Session) applyPush(reply string, k *km2) error {
	p := Pushed{PeerID: -1, Raw: reply, Remote: s.remote, Compress: s.cfg.CompLZO}
	var mask netip.Addr
	for _, opt := range strings.Split(reply, ",") {
		f := strings.Fields(opt)
		if len(f) == 0 {
			continue
		}
		arg := func(i int) string {
			if i < len(f) {
				return f[i]
			}
			return ""
		}
		switch f[0] {
		case "ifconfig":
			if a, err := netip.ParseAddr(arg(1)); err == nil {
				p.LocalIP = a
			}
			if m, err := netip.ParseAddr(arg(2)); err == nil {
				mask = m
			}
		case "route-gateway":
			if a, err := netip.ParseAddr(arg(1)); err == nil {
				p.Gateway = a
			}
		case "dhcp-option":
			if strings.EqualFold(arg(1), "DNS") {
				if a, err := netip.ParseAddr(arg(2)); err == nil && a.Is4() {
					p.DNS = append(p.DNS, a)
				}
			}
		case "dns":
			// OpenVPN 2.6: "dns server 0 address 10.8.0.1"
			if arg(1) == "server" && arg(3) == "address" {
				if a, err := netip.ParseAddr(arg(4)); err == nil && a.Is4() {
					p.DNS = append(p.DNS, a)
				}
			}
		case "cipher":
			p.Cipher = strings.ToUpper(arg(1))
		case "peer-id":
			if n, err := strconv.Atoi(arg(1)); err == nil && n >= 0 && n < 1<<24 {
				p.PeerID = int32(n)
			}
		case "ping":
			if n, err := strconv.Atoi(arg(1)); err == nil && n > 0 {
				p.Ping = time.Duration(n) * time.Second
			}
		case "ping-restart":
			if n, err := strconv.Atoi(arg(1)); err == nil && n > 0 {
				p.Restart = time.Duration(n) * time.Second
			}
		case "key-derivation":
			p.EKM = arg(1) == "tls-ekm"
		case "protocol-flags":
			for _, fl := range f[1:] {
				if fl == "tls-ekm" {
					p.EKM = true
				}
			}
		case "tun-mtu":
			if n, err := strconv.Atoi(arg(1)); err == nil {
				p.MTU = n
			}
		case "comp-lzo", "compress":
			if f[0] == "comp-lzo" && arg(1) != "no" {
				return errors.New("server pushes LZO compression (insecure, not supported)")
			}
			if f[0] == "compress" && arg(1) != "" && arg(1) != "stub" && arg(1) != "stub-v2" {
				return errors.New("server pushes compression " + arg(1) + " (not supported)")
			}
			p.Compress = f[0] == "comp-lzo" || arg(1) == "stub"
		}
	}
	if !p.LocalIP.Is4() {
		return errors.New("server pushed no IPv4 address (ifconfig)")
	}
	bits := 32
	if mask.Is4() && mask.AsSlice()[0] == 255 { // topology subnet: "ifconfig ip netmask"
		ones := 0
		for _, b := range mask.AsSlice() {
			for i := 7; i >= 0; i-- {
				if b&(1<<i) != 0 {
					ones++
				}
			}
		}
		bits = ones
	}
	p.Prefix = netip.PrefixFrom(p.LocalIP, bits).Masked()
	if p.Cipher == "" {
		p.Cipher = s.fallbackCipher() // server without cipher negotiation
	}
	if !supportedCipher(p.Cipher) {
		return fmt.Errorf("server chose data cipher %s (not supported; supported: %s)", p.Cipher, strings.Join(SupportedCiphers, ", "))
	}
	if p.Restart == 0 {
		p.Restart = 120 * time.Second
	}
	s.mu.Lock()
	p.Group, p.PQ = s.pushed.Group, s.pushed.PQ
	s.pushed = p
	s.cipher = p.Cipher
	s.mu.Unlock()
	if err := s.installKeys(k); err != nil {
		return err
	}
	s.mu.Lock()
	s.renegAt = time.Now().Add(jitter(s.opts.RenegotiateAfter))
	s.mu.Unlock()
	return nil
}

func jitter(d time.Duration) time.Duration {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return d - d/10 + time.Duration(int64(b[0])*int64(d/10)/255)
}

// installKeys derives the data channel keys of a finished key exchange.
func (s *Session) installKeys(k *km2) error {
	s.mu.Lock()
	ekm, name := s.pushed.EKM, s.cipher
	s.mu.Unlock()
	var km keyMaterial
	if ekm {
		st := k.tls.ConnectionState()
		b, err := st.ExportKeyingMaterial("EXPORTER-OpenVPN-datakeys", nil, len(km))
		if err != nil {
			return fmt.Errorf("key export: %w", err)
		}
		copy(km[:], b)
	} else {
		seed1 := append(append([]byte(nil), k.cRand1[:]...), k.sRand1[:]...)
		master := prf(k.preMaster[:], "OpenVPN master secret", seed1, 48)
		seed2 := append(append([]byte(nil), k.cRand2[:]...), k.sRand2[:]...)
		seed2 = append(seed2, s.local[:]...)
		seed2 = append(seed2, s.peer[:]...)
		copy(km[:], prf(master, "OpenVPN key expansion", seed2, len(km)))
	}
	dk, err := newDataKeys(name, s.cfg.Auth, &km, k.keyID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.oldKeys, s.keys = s.keys, dk
	s.mu.Unlock()
	return nil
}

// controlLoop answers control messages after the handshake (renegotiation,
// RESTART, exit notifications).
func (s *Session) controlLoop(ks *keyState, msgs <-chan string, errc <-chan error) {
	for {
		select {
		case <-s.done:
			return
		case err := <-errc:
			if !s.retired(ks) {
				s.fail(fmt.Errorf("control channel: %w", err))
			}
			return
		case m := <-msgs:
			switch {
			case strings.HasPrefix(m, "RESTART"), strings.HasPrefix(m, "HALT"), strings.HasPrefix(m, "EXIT"):
				s.fail(fmt.Errorf("server: %s", m))
				return
			case strings.HasPrefix(m, "AUTH_FAILED"):
				s.fail(fmt.Errorf("%w: %s", ErrAuthFailed, m))
				return
			default:
				s.log.Debug("openvpn: control message", "msg", m)
			}
		}
	}
}

// retired: the session ended, or a renegotiation replaced this key state (its
// TLS session ends then, which is no error).
func (s *Session) retired(ks *keyState) bool {
	select {
	case <-s.done:
		return true
	default:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.states[ks.keyID] != ks
}

func (s *Session) newKeyState(id byte) *keyState {
	ks := newKeyState(s, id)
	s.mu.Lock()
	if old := s.states[id]; old != nil {
		old.close(errors.New("key id reused"))
	}
	s.states[id] = ks
	s.mu.Unlock()
	return ks
}

// renegotiate starts a new key state (soft reset), either because the server
// sent P_CONTROL_SOFT_RESET_V1 (first packet p) or on our own timer.
func (s *Session) renegotiate(id byte, first *ctrlPacket) {
	ks := s.newKeyState(id)
	if first != nil {
		ks.receive(first)
	}
	go func() {
		if err := ks.sendMsg(opSoftResetV1, nil); err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), s.opts.HandshakeTimeout)
		defer cancel()
		tc, k, err := s.negotiate(ctx, ks, false)
		if err != nil {
			s.log.Warn("openvpn: renegotiation failed", "remote", s.remote.String(), "key_id", id, "error", err)
			s.fail(fmt.Errorf("renegotiation: %w", err))
			return
		}
		s.log.Debug("openvpn: new data channel key", "key_id", id)
		s.mu.Lock()
		s.renegAt = time.Now().Add(jitter(s.opts.RenegotiateAfter))
		// retire key states older than the previous one
		for kid, st := range s.states {
			if kid != id && (s.oldKeys == nil || kid != s.oldKeys.keyID) {
				st.close(nil)
				delete(s.states, kid)
			}
		}
		s.mu.Unlock()
		// drain control messages of the new TLS session
		go func() {
			for {
				m, err := k.reader.ReadString(0)
				if err != nil {
					return
				}
				m = strings.TrimRight(m, "\x00")
				if strings.HasPrefix(m, "RESTART") || strings.HasPrefix(m, "HALT") {
					s.fail(fmt.Errorf("server: %s", m))
					return
				}
			}
		}()
		_ = tc
	}()
}

// sendControl writes a control packet (adding session ids and acks).
func (s *Session) sendControl(q *ctrlPacket, acks []uint32) error {
	c := *q // tick may send the same message again at the same time
	p := &c
	s.log.Debug("openvpn: control out", "op", opName(p.op), "key_id", p.keyID, "id", p.id, "acks", acks, "len", len(p.payload))
	p.session = s.local
	p.acks = acks
	if len(acks) > 0 && s.peerKnown.Load() {
		p.remote = s.peer
	}
	return s.writeRaw(s.wrap.wrap(p))
}

func (s *Session) writeRaw(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.tcp {
		buf := make([]byte, 2+len(b))
		binary.BigEndian.PutUint16(buf, uint16(len(b)))
		copy(buf[2:], b)
		b = buf
	}
	_, err := s.conn.Write(b)
	if err == nil {
		s.stats.out.Add(uint64(len(b)))
	}
	return err
}

func (s *Session) readLoop() {
	buf := make([]byte, 65536)
	br := bufio.NewReaderSize(s.conn, 65536)
	for {
		var pkt []byte
		if s.tcp {
			var l [2]byte
			if _, err := io.ReadFull(br, l[:]); err != nil {
				s.fail(fmt.Errorf("connection: %w", err))
				return
			}
			n := int(binary.BigEndian.Uint16(l[:]))
			if _, err := io.ReadFull(br, buf[:n]); err != nil {
				s.fail(fmt.Errorf("connection: %w", err))
				return
			}
			pkt = buf[:n]
		} else {
			n, err := s.conn.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				s.fail(fmt.Errorf("connection: %w", err))
				return
			}
			pkt = buf[:n]
		}
		if len(pkt) == 0 {
			continue
		}
		s.stats.in.Add(uint64(len(pkt)))
		s.lastRecv.Store(time.Now().UnixNano())
		op, keyID := pkt[0]>>3, pkt[0]&7
		switch {
		case op == opDataV1 || op == opDataV2:
			s.handleData(pkt, keyID)
		case isControl(op):
			p, err := s.wrap.unwrap(pkt)
			if err != nil {
				s.log.Debug("openvpn: dropped control packet", "error", err)
				continue
			}
			s.handleControl(p)
		default:
			s.log.Debug("openvpn: unknown opcode", "op", op)
		}
	}
}

func (s *Session) handleControl(p *ctrlPacket) {
	s.log.Debug("openvpn: control in", "op", opName(p.op), "key_id", p.keyID, "id", p.id, "acks", p.acks, "len", len(p.payload))
	if p.op == opHardResetServerV2 && !s.peerKnown.Load() {
		s.peer = p.session
		s.peerKnown.Store(true)
	}
	if !s.peerKnown.Load() || p.session != s.peer {
		return // not our server session
	}
	if len(p.acks) > 0 && p.remote != s.local {
		return
	}
	s.mu.Lock()
	ks := s.states[p.keyID]
	s.mu.Unlock()
	if ks == nil {
		if p.op == opSoftResetV1 {
			s.renegotiate(p.keyID, p)
		}
		return
	}
	ks.receive(p)
}

func (s *Session) handleData(pkt []byte, keyID byte) {
	s.mu.Lock()
	k := s.keys
	if k == nil || k.keyID != keyID {
		k = s.oldKeys
	}
	compress := s.pushed.Compress
	s.mu.Unlock()
	if k == nil || k.keyID != keyID {
		return
	}
	plain, err := k.open(pkt)
	if err != nil {
		s.log.Debug("openvpn: dropped data packet", "error", err)
		return
	}
	if s.frag != nil {
		// fragment header inside the encryption, before the compression frame
		if plain = s.frag.join(plain, time.Now()); plain == nil {
			return
		}
	}
	if compress && len(plain) > 0 {
		if plain[0] != 0xfa { // NO_COMPRESS
			return
		}
		plain = plain[1:]
	}
	if isPing(plain) || isOCC(plain) || len(plain) == 0 {
		return
	}
	if cb := s.opts.OnPacket; cb != nil {
		cb(plain)
	}
}

// WritePacket sends one IP packet through the tunnel.
func (s *Session) WritePacket(ip []byte) error {
	s.mu.Lock()
	k, peer, compress := s.keys, s.pushed.PeerID, s.pushed.Compress
	s.mu.Unlock()
	if k == nil {
		return errors.New("data channel not ready")
	}
	if compress {
		ip = append([]byte{0xfa}, ip...)
	}
	if s.frag != nil {
		parts := s.frag.split(ip)
		if parts == nil {
			return errors.New("packet too large for fragment")
		}
		for _, part := range parts {
			b, err := k.seal(peer, part)
			if err != nil {
				return err
			}
			if err := s.writeRaw(b); err != nil {
				return err
			}
		}
		return nil
	}
	b, err := k.seal(peer, ip)
	if err != nil {
		return err
	}
	return s.writeRaw(b)
}

func (s *Session) timerLoop() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	var lastPing time.Time
	for {
		select {
		case <-s.done:
			return
		case now := <-t.C:
			s.mu.Lock()
			states := make([]*keyState, 0, len(s.states))
			for _, ks := range s.states {
				states = append(states, ks)
			}
			ping, restart, ready, renegAt := s.pushed.Ping, s.pushed.Restart, s.keys != nil, s.renegAt
			s.mu.Unlock()
			for _, ks := range states {
				ks.mu.Lock()
				ks.cond.Broadcast() // wake readers waiting on a deadline
				ks.mu.Unlock()
				if err := ks.tick(now, s.opts.HandshakeTimeout*2); err != nil {
					s.fail(err)
					return
				}
			}
			if !ready {
				continue
			}
			if ping > 0 && now.Sub(lastPing) >= ping {
				lastPing = now
				_ = s.WritePacket(pingPayload)
			}
			if restart > 0 && now.Sub(time.Unix(0, s.lastRecv.Load())) > restart {
				s.fail(fmt.Errorf("no packets from the server for %s (ping-restart)", restart))
				return
			}
			if !renegAt.IsZero() && now.After(renegAt) {
				s.mu.Lock()
				id := s.nextKeyIDLocked()
				s.renegAt = time.Time{}
				s.mu.Unlock()
				s.renegotiate(id, nil)
			}
		}
	}
}

func (s *Session) nextKeyIDLocked() byte {
	cur := byte(0)
	if s.keys != nil {
		cur = s.keys.keyID
	}
	n := (cur + 1) & 7
	if n == 0 {
		n = 1
	}
	return n
}

func (s *Session) fail(err error) {
	s.errOnce.Do(func() {
		s.err = err
		close(s.done)
		s.mu.Lock()
		for _, ks := range s.states {
			ks.close(err)
		}
		s.mu.Unlock()
		_ = s.conn.Close()
	})
}

// Done is closed when the session ended; Err tells why.
func (s *Session) Done() <-chan struct{} { return s.done }

// Err is the reason the session ended (nil while it runs).
func (s *Session) Err() error {
	select {
	case <-s.done:
		return s.err
	default:
		return nil
	}
}

// Pushed returns the configuration the server assigned.
func (s *Session) Pushed() Pushed {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pushed
}

// SinceReceive is the time since the last packet from the server (it sends
// pings, so a live tunnel never stays quiet for long).
func (s *Session) SinceReceive() time.Duration {
	return time.Since(time.Unix(0, s.lastRecv.Load()))
}

// Bytes reports the bytes sent and received on the outer connection.
func (s *Session) Bytes() (in, out uint64) { return s.stats.in.Load(), s.stats.out.Load() }

// Close ends the session (telling a UDP server we are gone).
func (s *Session) Close() error {
	select {
	case <-s.done:
	default:
		s.mu.Lock()
		ks := s.states[0]
		if s.keys != nil {
			ks = s.states[s.keys.keyID]
		}
		s.mu.Unlock()
		if ks != nil && !s.tcp {
			// explicit exit notification (OCC_EXIT), so a UDP server frees
			// our slot at once instead of waiting for ping-restart
			_ = s.WritePacket(occExit)
		}
	}
	s.fail(net.ErrClosed)
	return nil
}
