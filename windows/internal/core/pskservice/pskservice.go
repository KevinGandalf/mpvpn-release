// Package pskservice is MPVPN's own preshared-key service for WireGuard: a
// device that is connected to a MPVPN box asks, inside the tunnel, for a fresh
// random preshared key and gets it over TLS 1.3 with the hybrid post-quantum
// key exchange X25519MLKEM768 (no fallback). It registers a new, short-lived
// WireGuard key with the request and switches to key + PSK; the key and PSK
// of its configuration file stay valid as the way (back) in.
//
// This file is the protocol and the client (also used by MPVPN Lite); the
// server is part of internal/mgmtwg.
//
// Authentication, both ways: the device pins the SHA-256 of the service's
// public key (from its file), and both sides prove that they know the static
// PSK of the file with an HMAC bound to this TLS connection (exporter). The
// HMAC does not depend on signatures a quantum computer could forge.
package pskservice

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const (
	// Path of the exchange (POST, JSON).
	Path = "/v1/psk"
	// marker introduces the service in a wg-quick file. It is a comment, so
	// the WireGuard apps ignore it and use the static PSK of the file.
	marker = "MPVPN-PSK"

	labelExporter = "EXPORTER-mpvpn-psk-v1"
	labelClient   = "mpvpn-psk-v1 client"
	labelServer   = "mpvpn-psk-v1 server"
)

// ErrUnavailable: the service cannot be reached (switched off on the box).
var ErrUnavailable = errors.New("the MPVPN box offers no preshared-key service (switched off?)")

// Service is where a device gets its preshared keys.
type Service struct {
	Addr netip.AddrPort // inside the tunnel
	Pin  [32]byte       // SHA-256 of the service's public key (SPKI)
}

// Line is the comment line for a device file.
func (s Service) Line() string {
	return "# " + marker + " = " + s.Addr.String() + " " + base64.StdEncoding.EncodeToString(s.Pin[:])
}

// FromConf finds the service in a wg-quick file.
func FromConf(conf string) (Service, bool) {
	for _, l := range strings.Split(conf, "\n") {
		l, ok := strings.CutPrefix(strings.TrimSpace(l), "#")
		if !ok {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || strings.TrimSpace(k) != marker {
			continue
		}
		f := strings.Fields(v)
		if len(f) != 2 {
			continue
		}
		ap, err := netip.ParseAddrPort(f[0])
		pin, err2 := base64.StdEncoding.DecodeString(f[1])
		if err != nil || err2 != nil || len(pin) != 32 || ap.Port() == 0 {
			continue
		}
		return Service{Addr: ap, Pin: [32]byte(pin)}, true
	}
	return Service{}, false
}

// Request of a device. Keys are raw 32 bytes (base64 in JSON).
type Request struct {
	DeviceKey    []byte `json:"device_key"`    // public key of the device file
	EphemeralKey []byte `json:"ephemeral_key"` // new public key
	Proof        []byte `json:"proof"`
}

// Response with the new preshared key.
type Response struct {
	PSK        []byte `json:"psk"`
	RenewAfter int    `json:"renew_after"` // seconds
	Proof      []byte `json:"proof"`
}

// TLSConfig is the common base: TLS 1.3 and X25519MLKEM768, nothing else.
func TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
	}
}

// Pin is the SHA-256 of a certificate's public key.
func Pin(c *x509.Certificate) [32]byte { return sha256.Sum256(c.RawSubjectPublicKeyInfo) }

func proof(cs *tls.ConnectionState, psk []byte, label string, parts ...[]byte) ([]byte, error) {
	if cs == nil || cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
		return nil, errors.New("psk service: connection is not post-quantum")
	}
	ekm, err := cs.ExportKeyingMaterial(labelExporter, nil, 32)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, psk)
	m.Write([]byte(label))
	m.Write(ekm)
	for _, p := range parts { // all parts are 32 bytes
		m.Write(p)
	}
	return m.Sum(nil), nil
}

// ClientProof proves the static PSK for a request on this connection.
func ClientProof(cs *tls.ConnectionState, static, deviceKey, ephemeralKey []byte) ([]byte, error) {
	return proof(cs, static, labelClient, deviceKey, ephemeralKey)
}

// ServerProof proves the static PSK for the answer.
func ServerProof(cs *tls.ConnectionState, static, ephemeralKey, psk []byte) ([]byte, error) {
	return proof(cs, static, labelServer, ephemeralKey, psk)
}

// Result of an exchange.
type Result struct {
	PrivateKey [32]byte // new WireGuard key of the device
	PSK        [32]byte
	Renew      time.Duration
}

// Fetch gets a new key + PSK. dial connects through the tunnel; device is the
// private key and static the preshared key of the device file.
func Fetch(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), s Service, device *ecdh.PrivateKey, static []byte) (*Result, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err := dial(ctx, "tcp", s.Addr.String())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()

	cfg := TLSConfig()
	cfg.InsecureSkipVerify = true // the pin below replaces the CA check
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("no certificate")
		}
		if p := Pin(cs.PeerCertificates[0]); subtle.ConstantTimeCompare(p[:], s.Pin[:]) != 1 {
			return errors.New("certificate does not match the pin in the device file")
		}
		return nil
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("psk service: TLS: %w", err)
	}
	cs := conn.ConnectionState()
	req := Request{DeviceKey: device.PublicKey().Bytes(), EphemeralKey: eph.PublicKey().Bytes()}
	if req.Proof, err = ClientProof(&cs, static, req.DeviceKey, req.EphemeralKey); err != nil {
		return nil, err
	}
	body, _ := json.Marshal(req)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+s.Addr.String()+Path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Close = true
	tr := &http.Transport{DisableKeepAlives: true, DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
	res, err := tr.RoundTrip(hreq)
	if err != nil {
		return nil, fmt.Errorf("psk service: %w", err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 16<<10))
	if err != nil {
		return nil, fmt.Errorf("psk service: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("psk service: refused (HTTP %d %s)", res.StatusCode, strings.TrimSpace(string(data)))
	}
	var ans Response
	if err := json.Unmarshal(data, &ans); err != nil || len(ans.PSK) != 32 {
		return nil, errors.New("psk service: malformed answer")
	}
	want, err := ServerProof(&cs, static, req.EphemeralKey, ans.PSK)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(want, ans.Proof) {
		return nil, errors.New("psk service: the answer is not from this box (wrong proof)")
	}
	r := &Result{Renew: min(max(time.Duration(ans.RenewAfter)*time.Second, time.Minute), 24*time.Hour)}
	copy(r.PrivateKey[:], eph.Bytes())
	copy(r.PSK[:], ans.PSK)
	clear(ans.PSK)
	return r, nil
}
