// Package obfuscation hides WireGuard inside HTTPS. The server (on an own VPS)
// accepts a WebSocket on a secret path – or a raw TLS stream of length-prefixed
// datagrams – checks the token and hands the datagrams to the local WireGuard
// socket. Every other request gets an ordinary web page (decoy). The client
// side (client.go) is used by WireGuard uplinks with an [Obfuscation] section.
//
// Built into the release binary and the RAM-disk image (-tags obfs); it only
// works with a license that has the feature "obfuscation".
package obfuscation

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/tlsutil"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

const maxDatagram = 2048

// DefaultPath is used when no secret tunnel path is configured.
const DefaultPath = "/tunnel"

// Options of the server.
type Options struct {
	Mode   string // websocket | tls
	Listen string // e.g. :443
	Target string // local WireGuard socket
	Token  string
	Path   string // secret WebSocket path (default /tunnel)
	Domain string // ACME (Let's Encrypt) certificate for this name; empty = self-signed
	Cache  string // ACME cache directory
	// Managed looks up the certificate of the certificate management for a
	// name; it wins over the relay's own ACME certificate (needs Domain).
	Managed func(name string) *tls.Certificate
	Decoy   string // directory served on every other path; empty = built-in page
}

type Server struct {
	o   Options
	srv *http.Server
	ln  net.Listener
	mu  sync.Mutex
	fp  string
}

// New keeps the old signature for callers that only need the basics.
func New(mode, listen, target, token string) *Server {
	return NewWithOptions(Options{Mode: mode, Listen: listen, Target: target, Token: token})
}

func NewWithOptions(o Options) *Server {
	if o.Path == "" {
		o.Path = DefaultPath
	}
	if !strings.HasPrefix(o.Path, "/") {
		o.Path = "/" + o.Path
	}
	return &Server{o: o}
}

// Addr returns the bound address once the server listens (tests).
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.ln.Addr()
	}
	return nil
}

func (s *Server) Start() error {
	if s.o.Token == "" {
		return fmt.Errorf("obfuscation token is required")
	}
	tcfg, err := s.tlsConfig()
	if err != nil {
		return err
	}
	switch s.o.Mode {
	case "tls":
		return s.startTLS(tcfg)
	default:
		return s.startWebSocket(tcfg)
	}
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.srv != nil {
		return s.srv.Shutdown(ctx)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.ln.Close()
	}
	return nil
}

// tlsConfig: an ACME certificate for Domain (TLS-ALPN-01 on the same port),
// a self-signed one otherwise.
func (s *Server) tlsConfig() (*tls.Config, error) {
	if s.o.Domain != "" {
		cache := s.o.Cache
		if cache == "" {
			cache = filepath.Join(os.TempDir(), "mpvpn-acme")
		}
		m := &autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist(s.o.Domain), Cache: autocert.DirCache(cache)}
		c := m.TLSConfig()
		c.MinVersion = tls.VersionTLS12
		if own := c.GetCertificate; s.o.Managed != nil {
			c.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if !slices.Contains(h.SupportedProtos, acme.ALPNProto) {
					name := h.ServerName
					if name == "" {
						name = s.o.Domain
					}
					if m := s.o.Managed(name); m != nil {
						return m, nil
					}
				}
				return own(h)
			}
		}
		slog.Info("obfuscation: ACME certificate", "domain", s.o.Domain, "cache", cache)
		return c, nil
	}
	// Self-signed: kept in Cache (default /var/lib/mpvpn/obfs) so the
	// fingerprint clients pin (Pin = …) survives restarts.
	dir := s.o.Cache
	if dir == "" {
		dir = "/var/lib/mpvpn/obfs"
	}
	cert, err := loadOrCreateSelfSigned(filepath.Join(dir, "obfs-cert.pem"), filepath.Join(dir, "obfs-key.pem"))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(cert.Certificate[0])
	s.mu.Lock()
	s.fp = hex.EncodeToString(sum[:])
	s.mu.Unlock()
	slog.Info("obfuscation: self-signed certificate – put this in the clients' [Obfuscation] Pin", "pin", s.fp)
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}, nil
}

// Fingerprint is the SHA-256 of the self-signed certificate (hex), for the
// clients' Pin; "" with an ACME certificate.
func (s *Server) Fingerprint() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fp
}

func loadOrCreateSelfSigned(certFile, keyFile string) (tls.Certificate, error) {
	if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		return c, nil
	}
	// neutral: no product name, host name or LAN addresses in a certificate
	// that every visitor of the relay sees
	cert, certPEM, keyPEM, err := tlsutil.GenerateNeutral("localhost")
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err == nil {
		if err := tlsutil.WritePair(certFile, keyFile, certPEM, keyPEM); err != nil {
			slog.Warn("obfuscation: cannot keep the certificate – the Pin changes on restart", "error", err)
		}
	}
	return cert, nil
}

func (s *Server) listen(c *tls.Config) (net.Listener, error) {
	ln, err := tls.Listen("tcp", s.o.Listen, c)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	return ln, nil
}

func (s *Server) startWebSocket(c *tls.Config) error {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	decoy := s.decoyHandler()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != s.o.Path || !websocket.IsWebSocketUpgrade(r) || !s.authorizedHTTP(r) {
			// Wrong path, no upgrade or no token: look like a plain website.
			decoy.ServeHTTP(w, r)
			return
		}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		s.handleWS(ws)
	})
	s.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          nil,
	}
	ln, err := s.listen(c)
	if err != nil {
		return err
	}
	slog.Info("obfuscation: WebSocket/TLS server starting", "listen", ln.Addr().String(), "path", s.o.Path, "acme", s.o.Domain != "")
	return s.srv.Serve(ln)
}

func (s *Server) decoyHandler() http.Handler {
	if s.o.Decoy != "" {
		if st, err := os.Stat(s.o.Decoy); err == nil && st.IsDir() {
			fs := http.FileServer(http.Dir(s.o.Decoy))
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Server", "nginx")
				fs.ServeHTTP(w, r)
			})
		}
		slog.Warn("obfuscation: decoy directory not found – using the built-in page", "decoy", s.o.Decoy)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, decoyPage)
	})
}

const decoyPage = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Welcome</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>body{font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem;color:#333}</style></head>
<body><h1>Welcome</h1><p>This site is under construction. Please check back soon.</p></body></html>
`

func (s *Server) startTLS(c *tls.Config) error {
	ln, err := s.listen(c)
	if err != nil {
		return err
	}
	slog.Info("obfuscation: TLS datagram tunnel starting", "listen", ln.Addr().String())
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleStream(conn)
		}
	}()
	return nil
}

func (s *Server) tokenOK(t string) bool {
	return s.o.Token != "" && subtle.ConstantTimeCompare([]byte(t), []byte(s.o.Token)) == 1
}

func (s *Server) authorizedHTTP(r *http.Request) bool {
	if s.tokenOK(r.Header.Get("X-MPVPN-Token")) {
		return true
	}
	if b, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && s.tokenOK(b) {
		return true
	}
	return s.tokenOK(r.URL.Query().Get("token"))
}

func (s *Server) handleWS(ws *websocket.Conn) {
	defer ws.Close()
	target, err := net.DialTimeout("udp", s.o.Target, 5*time.Second)
	if err != nil {
		slog.Warn("obfuscation: failed to dial target", "target", s.o.Target, "error", err)
		return
	}
	relayWS(ws, target)
}

func (s *Server) handleStream(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	tok, err := readFrame(conn)
	if err != nil || !s.tokenOK(string(tok)) {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	target, err := net.DialTimeout("udp", s.o.Target, 5*time.Second)
	if err != nil {
		slog.Warn("obfuscation: failed to dial target", "target", s.o.Target, "error", err)
		return
	}
	defer target.Close()

	errc := make(chan struct{}, 2)
	go func() {
		for {
			frame, err := readFrame(conn)
			if err != nil {
				errc <- struct{}{}
				return
			}
			if _, err := target.Write(frame); err != nil {
				errc <- struct{}{}
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, maxDatagram)
		for {
			_ = target.SetReadDeadline(time.Now().Add(180 * time.Second))
			n, err := target.Read(buf)
			if err != nil {
				errc <- struct{}{}
				return
			}
			if err := writeFrame(conn, buf[:n]); err != nil {
				errc <- struct{}{}
				return
			}
		}
	}()
	<-errc
}

func relayWS(ws *websocket.Conn, target net.Conn) {
	defer target.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer target.Close()
		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if _, err := target.Write(data); err != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer ws.Close()
		buf := make([]byte, maxDatagram)
		for {
			_ = target.SetReadDeadline(time.Now().Add(180 * time.Second))
			n, err := target.Read(buf)
			if err != nil {
				return
			}
			if err := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); err != nil {
				return
			}
		}
	}()
	wg.Wait()
}

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > maxDatagram {
		return nil, io.ErrUnexpectedEOF
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeFrame(w io.Writer, p []byte) error {
	if len(p) == 0 || len(p) > maxDatagram {
		return io.ErrShortBuffer
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(p)))
	// One write: the header and the datagram in the same TLS record.
	buf := make([]byte, 0, 2+len(p))
	buf = append(append(buf, hdr[:]...), p...)
	_, err := w.Write(buf)
	return err
}
