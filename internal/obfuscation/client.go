package obfuscation

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// ClientConfig is the [Obfuscation] section of a WireGuard uplink:
//
//	[Obfuscation]
//	URL   = wss://edge.example.com/stream   (or tls://host:443)
//	Token = <shared secret>
//	Mode  = auto        # auto: direct UDP first, wrapper when UDP is blocked; always: wrapper only
//	Pin   = <sha256 of the server certificate, hex>  # optional, for self-signed servers
//	SNI   = cdn.example.com                          # optional
type ClientConfig struct {
	URL   string
	Token string
	Mode  string
	Pin   string
	SNI   string
}

// Parse reads the [Obfuscation] section of a wg-quick text (nil when absent).
func Parse(conf string) (*ClientConfig, error) {
	var c *ClientConfig
	in := false
	sc := bufio.NewScanner(strings.NewReader(conf))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			in = strings.EqualFold(line, "[obfuscation]")
			if in && c == nil {
				c = &ClientConfig{Mode: "auto"}
			}
			continue
		}
		if !in {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("[Obfuscation]: line without '=': %q", line)
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "url", "endpoint":
			c.URL = v
		case "token":
			c.Token = v
		case "mode":
			c.Mode = strings.ToLower(v)
		case "pin", "pinsha256":
			c.Pin = strings.ToLower(strings.ReplaceAll(v, ":", ""))
		case "sni", "servername":
			c.SNI = v
		default:
			return nil, fmt.Errorf("[Obfuscation]: unknown key %q", strings.TrimSpace(k))
		}
	}
	if c == nil {
		return nil, nil
	}
	return c, c.Validate()
}

func (c *ClientConfig) Validate() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" || (u.Scheme != "wss" && u.Scheme != "tls") {
		return fmt.Errorf("[Obfuscation]: URL must be wss://host/path or tls://host:port")
	}
	if c.Token == "" {
		return errors.New("[Obfuscation]: Token is required")
	}
	if c.Mode != "auto" && c.Mode != "always" {
		return fmt.Errorf("[Obfuscation]: Mode must be auto or always, not %q", c.Mode)
	}
	if c.Pin != "" {
		if b, err := hex.DecodeString(c.Pin); err != nil || len(b) != sha256.Size {
			return errors.New("[Obfuscation]: Pin must be the SHA-256 of the server certificate (64 hex digits)")
		}
	}
	return nil
}

// Conn carries datagrams over a WebSocket or a framed TLS stream.
type Conn struct {
	ws  *websocket.Conn
	raw net.Conn
	wmu sync.Mutex
}

// DialFunc is the TCP dialer MPVPN passes in (carries the bypass mark so the
// wrapper connection does not loop back into the TUN).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Dial connects to the obfuscation server over TLS and returns a datagram Conn.
func Dial(ctx context.Context, c *ClientConfig, dial DialFunc) (*Conn, error) {
	u, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	server := c.SNI
	if server == "" {
		server = host
	}
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		dial = d.DialContext
	}
	raw, err := dial(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	tcfg := &tls.Config{ServerName: server, MinVersion: tls.VersionTLS12}
	if c.Pin != "" {
		want, _ := hex.DecodeString(c.Pin)
		tcfg.InsecureSkipVerify = true
		tcfg.VerifyConnection = func(cs tls.ConnectionState) error {
			for _, cert := range cs.PeerCertificates {
				sum := sha256.Sum256(cert.Raw)
				if subtle.ConstantTimeCompare(sum[:], want) == 1 {
					return nil
				}
			}
			return errors.New("obfuscation: server certificate does not match the pinned fingerprint")
		}
	}
	tconn := tls.Client(raw, tcfg)
	if err := tconn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	if u.Scheme == "tls" {
		// Raw framed stream: the token is the first frame.
		if err := writeFrame(tconn, []byte(c.Token)); err != nil {
			tconn.Close()
			return nil, err
		}
		return &Conn{raw: tconn}, nil
	}
	// WebSocket on the secret path, token in the header.
	path := u.Path
	if path == "" {
		path = DefaultPath
	}
	hdr := http.Header{"X-MPVPN-Token": {c.Token}}
	d := websocket.Dialer{
		NetDialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) { return tconn, nil },
		HandshakeTimeout:  10 * time.Second,
	}
	ws, resp, err := d.DialContext(ctx, "wss://"+server+path, hdr)
	if err != nil {
		tconn.Close()
		if resp != nil {
			return nil, fmt.Errorf("obfuscation: server refused the tunnel (HTTP %d) – wrong path or token?", resp.StatusCode)
		}
		return nil, err
	}
	ws.SetReadLimit(maxDatagram)
	return &Conn{ws: ws}, nil
}

// WriteDatagram sends one datagram to the server.
func (c *Conn) WriteDatagram(p []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.ws != nil {
		return c.ws.WriteMessage(websocket.BinaryMessage, p)
	}
	return writeFrame(c.raw, p)
}

// ReadDatagram returns the next datagram from the server.
func (c *Conn) ReadDatagram() ([]byte, error) {
	if c.ws != nil {
		_, data, err := c.ws.ReadMessage()
		return data, err
	}
	return readFrame(c.raw)
}

func (c *Conn) Close() error {
	if c.ws != nil {
		return c.ws.Close()
	}
	if c.raw != nil {
		return c.raw.Close()
	}
	return nil
}
