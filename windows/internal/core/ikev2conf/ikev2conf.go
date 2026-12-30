// Package ikev2conf parses MPVPN's IPsec/IKEv2 uplink profile: an INI-style
// [IKEv2] section with the server, identities and credentials, optionally
// followed by the CA certificate(s) as inline PEM. The fields map 1:1 to what
// providers hand out for routers (e.g. AdGuard VPN "Router konfigurieren":
// IP-Adresse, ID des externen Servers, Benutzername, Passwort, Zertifikat).
//
//	[IKEv2]
//	Server   = 203.0.113.10          # IP or host name, optional :port (default 500)
//	RemoteID = vpn.example.net       # server identity; also checked against the certificate
//	Username = alice                 # EAP-MSCHAPv2 (or PSK = … instead)
//	Password = secret
//	# LocalID = alice@example.net    # optional (EAP default: derived from Username)
//	# CA = system                    # trust the system roots instead of an inline CA
//	# MTU = 1400
//	# Ciphers = aes256gcm,chacha20poly1305,aes256cbc-sha256
//	# PQ = auto                      # hybrid ML-KEM (RFC 9370): auto | require | off
//	# KEM = mlkem768                 # or mlkem1024
//	-----BEGIN CERTIFICATE-----
//	…
//	-----END CERTIFICATE-----
//
// The package has no dependency on the IKEv2 implementation, so the config
// validator and the admin UI can check a profile without pulling it in.
package ikev2conf

import (
	"bufio"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Section is the header that marks an IKEv2 profile.
const Section = "[IKEv2]"

// Config is a parsed profile.
type Config struct {
	Server   string // host:port (port defaults to 500)
	RemoteID string // server identity (FQDN, IP or e-mail); empty = not checked by identity
	LocalID  string // own identity (optional)
	Username string // EAP-MSCHAPv2
	Password string
	PSK      string // pre-shared key (instead of EAP)

	// CAs are the inline trust anchors. SystemRoots is true when the profile
	// asks for the system roots (CA = system) or has no inline CA (EAP).
	CAs         []*x509.Certificate
	SystemRoots bool

	MTU     int      // inner MTU, 0 = default
	Ciphers []string // restricted/ordered suites, empty = all

	// PQ is the post-quantum mode of the IKE SA (hybrid ML-KEM, RFC 9370):
	// "auto" (default: offer it, connect classically if the server has none),
	// "require" (no connection without it) or "off". KEM is the ML-KEM
	// parameter set, "mlkem768" (default) or "mlkem1024".
	PQ      string
	KEM     string
	Unknown []string // keys MPVPN does not use (reported, not fatal)
}

// Ciphers MPVPN accepts in "Ciphers =" (names of go-ipsec's suites).
var KnownCiphers = []string{"aes256gcm", "chacha20poly1305", "aes256cbc-sha256"}

// PQ modes and KEMs MPVPN accepts in "PQ =" / "KEM =".
var (
	PQModes   = []string{"auto", "require", "off"}
	KnownKEMs = []string{"mlkem768", "mlkem1024"}
)

// IsProfile reports whether conf is an IKEv2 profile: its first section
// header (ignoring comments and blank lines) is [IKEv2].
func IsProfile(conf string) bool {
	sc := bufio.NewScanner(strings.NewReader(conf))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
			continue
		}
		return strings.EqualFold(l, Section)
	}
	return false
}

// Parse reads a profile.
func Parse(conf string) (*Config, error) {
	if !IsProfile(conf) {
		return nil, errors.New("not an IKEv2 profile (first section must be [IKEv2])")
	}
	c := &Config{}
	var pemBuf strings.Builder
	inPEM := false
	sc := bufio.NewScanner(strings.NewReader(conf))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		raw := sc.Text()
		l := strings.TrimSpace(raw)
		if strings.HasPrefix(l, "-----BEGIN ") {
			inPEM = true
		}
		if inPEM {
			pemBuf.WriteString(l)
			pemBuf.WriteByte('\n')
			if strings.HasPrefix(l, "-----END ") {
				inPEM = false
			}
			continue
		}
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
			continue
		}
		if strings.HasPrefix(l, "[") {
			if !strings.EqualFold(l, Section) {
				return nil, fmt.Errorf("line %d: unexpected section %s (only [IKEv2])", line, l)
			}
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", line)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "server", "remote", "endpoint":
			c.Server = v
		case "remoteid", "remote_id", "serverid":
			c.RemoteID = v
		case "localid", "local_id":
			c.LocalID = v
		case "username", "user", "eapuser":
			c.Username = v
		case "password", "pass", "eappassword":
			c.Password = v
		case "psk", "presharedkey":
			c.PSK = v
		case "ca", "cacert":
			if strings.EqualFold(v, "system") {
				c.SystemRoots = true
			} else if v != "" {
				return nil, fmt.Errorf("line %d: CA = %q – put the certificate inline as PEM, or CA = system", line, v)
			}
		case "mtu":
			n, err := strconv.Atoi(v)
			if err != nil || (n != 0 && (n < 576 || n > 1500)) {
				return nil, fmt.Errorf("line %d: MTU must be 576..1500", line)
			}
			c.MTU = n
		case "ciphers", "cipher":
			for _, s := range strings.Split(v, ",") {
				s = strings.ToLower(strings.TrimSpace(s))
				if s == "" {
					continue
				}
				if !known(s) {
					return nil, fmt.Errorf("line %d: unknown cipher %q (known: %s)", line, s, strings.Join(KnownCiphers, ", "))
				}
				c.Ciphers = append(c.Ciphers, s)
			}
		case "pq", "postquantum", "post_quantum":
			v = strings.ToLower(v)
			switch v {
			case "yes", "on", "true", "required":
				v = "require"
			case "no", "false", "none":
				v = "off"
			}
			if !slices.Contains(PQModes, v) {
				return nil, fmt.Errorf("line %d: PQ must be one of %s", line, strings.Join(PQModes, ", "))
			}
			c.PQ = v
		case "kem", "pqkem", "pq_kem":
			v = strings.ToLower(strings.ReplaceAll(v, "-", ""))
			if !slices.Contains(KnownKEMs, v) {
				return nil, fmt.Errorf("line %d: KEM must be one of %s", line, strings.Join(KnownKEMs, ", "))
			}
			c.KEM = v
		default:
			c.Unknown = append(c.Unknown, k)
		}
	}
	if inPEM {
		return nil, errors.New("certificate: -----END … line missing")
	}
	if err := c.parseCAs(pemBuf.String()); err != nil {
		return nil, err
	}
	return c, c.validate()
}

func known(s string) bool {
	for _, k := range KnownCiphers {
		if k == s {
			return true
		}
	}
	return false
}

func (c *Config) parseCAs(text string) error {
	rest := []byte(text)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return fmt.Errorf("PEM block %q: only CERTIFICATE is allowed (no keys in an IKEv2 profile)", b.Type)
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return fmt.Errorf("CA certificate: %w", err)
		}
		c.CAs = append(c.CAs, cert)
	}
	return nil
}

func (c *Config) validate() error {
	if c.Server == "" {
		return errors.New("Server is required")
	}
	host, port := c.Server, "500"
	if h, p, err := net.SplitHostPort(c.Server); err == nil {
		host, port = h, p
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("Server: invalid port %q", port)
	}
	if host == "" || strings.ContainsAny(host, " /") {
		return fmt.Errorf("Server: invalid host %q", host)
	}
	if a, err := netip.ParseAddr(host); err == nil && !a.Is4() {
		return errors.New("Server: only IPv4 addresses (IPv6 stays off on MPVPN hosts)")
	}
	c.Server = net.JoinHostPort(host, port)
	eap := c.Username != "" || c.Password != ""
	switch {
	case eap && c.PSK != "":
		return errors.New("use either Username/Password (EAP-MSCHAPv2) or PSK, not both")
	case eap && (c.Username == "" || c.Password == ""):
		return errors.New("EAP-MSCHAPv2 needs both Username and Password")
	case !eap && c.PSK == "":
		return errors.New("credentials missing: Username + Password, or PSK")
	case c.PSK != "" && c.LocalID == "":
		return errors.New("PSK needs LocalID (the identity the server expects)")
	}
	if eap && len(c.CAs) == 0 {
		// no inline CA: the server certificate must chain to a system root
		c.SystemRoots = true
	}
	return nil
}

// PQMode returns the effective post-quantum mode ("auto" when unset).
func (c *Config) PQMode() string {
	if c.PQ == "" {
		return "auto"
	}
	return c.PQ
}

// PQKEM returns the effective ML-KEM parameter set ("mlkem768" when unset).
func (c *Config) PQKEM() string {
	if c.KEM == "" {
		return "mlkem768"
	}
	return c.KEM
}

// EAP reports whether the profile authenticates with EAP-MSCHAPv2.
func (c *Config) EAP() bool { return c.Username != "" }

// Host returns the server host (without port).
func (c *Config) Host() string {
	h, _, _ := net.SplitHostPort(c.Server)
	return h
}

// Build writes a profile from form fields (admin UI, shell). caPEM may hold
// one or more PEM certificates, or DER (converted); empty = system roots.
func Build(server, remoteID, username, password, psk, localID string, ca []byte) (string, error) {
	var b strings.Builder
	b.WriteString(Section + "\n")
	kv := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			if strings.ContainsAny(v, "\r\n") {
				return
			}
			fmt.Fprintf(&b, "%s = %s\n", k, v)
		}
	}
	kv("Server", server)
	kv("RemoteID", remoteID)
	kv("LocalID", localID)
	kv("Username", username)
	kv("Password", password)
	kv("PSK", psk)
	pemText, err := CAToPEM(ca)
	if err != nil {
		return "", err
	}
	if pemText == "" {
		b.WriteString("CA = system\n")
	} else {
		b.WriteString(pemText)
	}
	out := b.String()
	if _, err := Parse(out); err != nil {
		return "", err
	}
	return out, nil
}

// CAToPEM accepts PEM (one or more certificates) or a single DER certificate
// (e.g. a .crt/.cer download) and returns PEM text; empty input gives "".
func CAToPEM(ca []byte) (string, error) {
	s := strings.TrimSpace(string(ca))
	if s == "" {
		return "", nil
	}
	if strings.Contains(s, "-----BEGIN") {
		var out strings.Builder
		rest := []byte(s)
		for {
			var blk *pem.Block
			blk, rest = pem.Decode(rest)
			if blk == nil {
				break
			}
			if blk.Type != "CERTIFICATE" {
				return "", fmt.Errorf("CA file: PEM block %q is not a certificate", blk.Type)
			}
			if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
				return "", fmt.Errorf("CA file: %w", err)
			}
			_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes})
		}
		if out.Len() == 0 {
			return "", errors.New("CA file: no certificate found")
		}
		return out.String(), nil
	}
	cert, err := x509.ParseCertificate(ca)
	if err != nil {
		return "", fmt.Errorf("CA file: neither PEM nor DER certificate: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), nil
}

// Redacted returns the profile with Password and PSK masked (logs, UI).
func Redacted(conf string) string {
	var out []string
	for _, l := range strings.Split(conf, "\n") {
		k, _, ok := strings.Cut(l, "=")
		if ok {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "password", "pass", "eappassword", "psk", "presharedkey":
				l = strings.TrimRight(k, " ") + " = ***"
			}
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// WithCA puts the provider's CA into a profile (PEM or DER, e.g. a
// downloaded surfshark_ikev2.crt or NordVPN root.der), replacing an inline
// certificate and a "CA = system" line. Used by the import, the provider
// assistant and -ipsec-add -ipsec-ca.
func WithCA(conf string, ca []byte) (string, error) {
	pemText, err := CAToPEM(ca)
	if err != nil {
		return "", err
	}
	if pemText == "" {
		return conf, nil
	}
	var out []string
	in := false
	for _, l := range strings.Split(strings.ReplaceAll(conf, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "-----BEGIN ") {
			in = true
		}
		k, _, isKV := strings.Cut(t, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		if !in && !(isKV && (k == "ca" || k == "cacert")) {
			out = append(out, l)
		}
		if strings.HasPrefix(t, "-----END ") {
			in = false
		}
	}
	res := strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n" + strings.TrimRight(pemText, "\n") + "\n"
	if _, err := Parse(res); err != nil {
		return "", err
	}
	return res, nil
}

// SetPQ writes the post-quantum lines of a profile: PQ = mode and KEM = kem
// right after the [IKEv2] header, replacing existing ones. Empty mode/kem
// drop the line (defaults: auto, mlkem768).
func SetPQ(conf, mode, kem string) (string, error) {
	mode, kem = strings.ToLower(strings.TrimSpace(mode)), strings.ToLower(strings.TrimSpace(kem))
	if mode != "" && !slices.Contains(PQModes, mode) {
		return "", fmt.Errorf("PQ must be one of %s", strings.Join(PQModes, ", "))
	}
	if kem != "" && !slices.Contains(KnownKEMs, kem) {
		return "", fmt.Errorf("KEM must be one of %s", strings.Join(KnownKEMs, ", "))
	}
	var b strings.Builder
	done := false
	for _, l := range strings.SplitAfter(conf, "\n") {
		k, _, _ := strings.Cut(strings.TrimSpace(l), "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "pq", "postquantum", "post_quantum", "kem", "pqkem", "pq_kem":
			continue
		}
		b.WriteString(l)
		if !done && strings.EqualFold(strings.TrimSpace(l), Section) {
			done = true
			if mode != "" {
				b.WriteString("PQ = " + mode + "\n")
			}
			if kem != "" {
				b.WriteString("KEM = " + kem + "\n")
			}
		}
	}
	out := b.String()
	if _, err := Parse(out); err != nil {
		return "", err
	}
	return out, nil
}
