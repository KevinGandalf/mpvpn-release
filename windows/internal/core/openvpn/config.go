// Package openvpn is a userspace OpenVPN client (protocol version 2, as spoken
// by OpenVPN 2.4 – 2.6 servers and the providers running them).
//
// It is written from the protocol description, without code from other
// OpenVPN implementations, so it can be licensed freely. The client brings up
// the control channel (reliable transport, TLS, optional tls-auth/tls-crypt),
// negotiates data channel keys and carries IP packets over an AEAD data
// channel. What it does with those packets is the caller's business – MPVPN
// feeds them into a userspace network stack, so no TUN device and no openvpn
// binary are involved.
package openvpn

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Proxy is an HTTP (CONNECT) or SOCKS5 proxy in front of a TCP server.
type Proxy struct {
	Type       string // "http" or "socks"
	Host       string
	Port       int
	User, Pass string // http-proxy basic auth (<http-proxy-user-pass>)
}

// Remote is one server address of a profile.
type Remote struct {
	Host  string
	Port  int
	Proto string // "udp" or "tcp"
}

func (r Remote) String() string {
	return r.Proto + "://" + net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
}

// Config is a parsed .ovpn client profile.
type Config struct {
	Remotes      []Remote
	RemoteRandom bool

	// Data channel ciphers the client offers (data-ciphers / ncp-ciphers,
	// plus "cipher" when it is an AEAD cipher), in order of preference.
	Ciphers []string
	// Fallback is the cipher for servers without cipher negotiation
	// ("cipher" or data-ciphers-fallback in the profile; "" = Ciphers[0]).
	Fallback string
	Auth     string // HMAC digest for tls-auth ("SHA1" default, "SHA256", "SHA512")

	CA   *x509.CertPool
	Cert []byte // PEM client certificate (optional with auth-user-pass)
	Key  []byte // PEM client key

	TLSCrypt   *StaticKey // tls-crypt
	TLSCryptV2 *TLSCryptV2Client
	// Proxy is http-proxy or socks-proxy (TCP profiles only).
	Proxy        *Proxy
	TLSAuth      *StaticKey // tls-auth
	KeyDirection int        // tls-auth key-direction: -1 bidirectional, 0 or 1

	AuthUserPass bool
	Username     string
	Password     string

	RemoteCertTLS  string // "server": the server certificate needs serverAuth
	VerifyX509Name string // optional: server certificate subject CN / name
	VerifyX509Type string // "subject", "name" or "name-prefix"
	TLSVersionMin  string
	// TLSGroups are the key exchange groups of tls-groups (empty: Go's
	// defaults, which put the hybrid X25519MLKEM768 first).
	TLSGroups []tls.CurveID

	// Fragment: "fragment N" – OpenVPN's own fragmentation of data packets
	// (0: off). The server must use the same setting.
	Fragment int
	// CompLZO: "comp-lzo no" – data packets carry the one-byte "not
	// compressed" frame even when the server does not push it.
	CompLZO bool

	// Unsupported lists directives MPVPN cannot honour but that do not stop
	// the tunnel (shown to the user); fatal ones make Parse fail.
	Unsupported []string
}

// IsProfile reports whether text looks like an OpenVPN client profile.
func IsProfile(text string) bool {
	hasRemote, hasClient := false, false
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) == 0 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "remote":
			hasRemote = true
		case "client", "tls-client", "<ca>", "dev", "proto":
			hasClient = true
		case "[interface]", "[peer]", "private_key", "privatekey":
			return false
		}
	}
	return hasRemote && hasClient
}

// fatal directives: honouring them is impossible or unsafe, so a profile
// using them is refused instead of silently connecting differently.
var fatal = map[string]string{
	"secret":            "static-key mode (no TLS) is not supported",
	"pkcs12":            "PKCS#12 files: put <ca>, <cert> and <key> inline instead",
	"comp-lzo-yes":      "compression is insecure (VORACLE) and not supported",
	"dev-type-tap":      "TAP (layer 2) profiles are not supported",
	"auth-user-pass-fn": "auth-user-pass with a file name: put the credentials inline (<auth-user-pass>)",
}

// ignored directives that only concern the local machine (MPVPN routes and
// resolves itself) or are defaults.
var ignored = map[string]bool{
	"client": true, "tls-client": true, "nobind": true, "persist-key": true, "persist-tun": true,
	"resolv-retry": true, "verb": true, "mute": true, "mute-replay-warnings": true, "dev": true,
	"pull": true, "redirect-gateway": true, "route": true, "route-ipv6": true, "dhcp-option": true,
	"block-outside-dns": true, "setenv": true, "script-security": true, "up": true, "down": true,
	"route-delay": true, "route-method": true, "fast-io": true, "sndbuf": true, "rcvbuf": true,
	"explicit-exit-notify": true, "auth-nocache": true, "reneg-sec": true, "ping": true,
	"ping-restart": true, "ping-exit": true, "keepalive": true, "tun-mtu": true, "mssfix": true,
	"connect-retry": true, "connect-retry-max": true, "server-poll-timeout": true,
	"hand-window": true, "tls-timeout": true, "float": true, "pull-filter": true, "ifconfig-nowarn": true,
	"tun-ipv6": true, "allow-compression": true, "key-method": true, "ns-cert-type": true,
	"remote-cert-ku": true, "tls-cipher": true, "tls-ciphersuites": true, "user": true, "group": true,
	"auth-retry": true, "push-peer-info": true, "machine-readable-output": true, "disable-dco": true,
	"block-ipv6": true, "status": true, "log": true, "log-append": true, "management": true,
	"windows-driver": true, "lport": true, "bind": true, "ignore-unknown-option": true, "route-nopull": true,
}

// Parse reads an .ovpn profile, with its keys and certificates inline
// (WithFiles puts separate files there).
func Parse(text string) (*Config, error) {
	c := &Config{KeyDirection: -1, Auth: "SHA1"}
	var cipher, fallback string
	var dataCiphers []string
	proto := "udp"
	port := 1194
	type rem struct {
		host        string
		port, proto string
	}
	var rems []rem
	blocks := map[string]string{}

	sc := bufio.NewScanner(strings.NewReader(strings.ReplaceAll(text, "\r\n", "\n")))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		// inline block <name> … </name>
		if strings.HasPrefix(line, "<") && strings.HasSuffix(line, ">") && !strings.HasPrefix(line, "</") {
			name := strings.ToLower(line[1 : len(line)-1])
			var b strings.Builder
			closed := false
			for sc.Scan() {
				lineNo++
				l := sc.Text()
				if strings.TrimSpace(strings.ToLower(l)) == "</"+name+">" {
					closed = true
					break
				}
				b.WriteString(l)
				b.WriteByte('\n')
			}
			if !closed {
				return nil, fmt.Errorf("line %d: <%s> is not closed", lineNo, name)
			}
			blocks[name] = b.String()
			continue
		}
		f := splitArgs(line)
		key := strings.ToLower(strings.TrimPrefix(f[0], "--"))
		args := f[1:]
		arg := func(i int) string {
			if i < len(args) {
				return args[i]
			}
			return ""
		}
		switch key {
		case "remote":
			if len(args) == 0 {
				return nil, fmt.Errorf("line %d: remote without host", lineNo)
			}
			rems = append(rems, rem{host: args[0], port: arg(1), proto: arg(2)})
		case "port", "rport":
			p, err := strconv.Atoi(arg(0))
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("line %d: invalid port", lineNo)
			}
			port = p
		case "proto":
			proto = arg(0)
		case "remote-random":
			c.RemoteRandom = true
		case "cipher":
			cipher = strings.ToUpper(arg(0))
		case "data-ciphers-fallback":
			fallback = strings.ToUpper(arg(0))
		case "data-ciphers", "ncp-ciphers":
			for _, x := range strings.Split(arg(0), ":") {
				if x = strings.ToUpper(strings.TrimSpace(x)); x != "" {
					dataCiphers = append(dataCiphers, x)
				}
			}
		case "auth":
			c.Auth = strings.ToUpper(arg(0))
		case "key-direction":
			d, err := strconv.Atoi(arg(0))
			if err != nil || (d != 0 && d != 1) {
				return nil, fmt.Errorf("line %d: key-direction must be 0 or 1", lineNo)
			}
			c.KeyDirection = d
		case "tls-auth":
			if a := arg(1); a != "" {
				d, err := strconv.Atoi(a)
				if err == nil {
					c.KeyDirection = d
				}
			}
			if a := arg(0); a != "" && a != "[inline]" {
				return nil, fmt.Errorf("line %d: tls-auth needs the file %s: add it, or put the key inline (<tls-auth>)", lineNo, baseName(a))
			}
			blocks["@tls-auth"] = "1"
		case "tls-crypt":
			if a := arg(0); a != "" && a != "[inline]" {
				return nil, fmt.Errorf("line %d: tls-crypt needs the file %s: add it, or put the key inline (<tls-crypt>)", lineNo, baseName(a))
			}
			blocks["@tls-crypt"] = "1"
		case "auth-user-pass":
			c.AuthUserPass = true
			if a := arg(0); a != "" && a != "[inline]" {
				return nil, errors.New(fatal["auth-user-pass-fn"])
			}
		case "remote-cert-tls":
			c.RemoteCertTLS = strings.ToLower(arg(0))
		case "remote-cert-eku": // the long form of remote-cert-tls
			if u := strings.ToLower(strings.Join(args, " ")); strings.Contains(u, "server auth") || strings.Contains(u, "1.3.6.1.5.5.7.3.1") {
				c.RemoteCertTLS = "server"
			}
		case "verify-x509-name":
			c.VerifyX509Name = arg(0)
			c.VerifyX509Type = strings.ToLower(arg(1))
			if c.VerifyX509Type == "" {
				c.VerifyX509Type = "subject"
			}
		case "tls-version-min":
			c.TLSVersionMin = arg(0)
		case "tls-groups", "ecdh-curve":
			for _, g := range strings.Split(arg(0), ":") {
				if id, ok := tlsGroup(g); ok {
					c.TLSGroups = append(c.TLSGroups, id)
				} else if g != "" {
					c.Unsupported = append(c.Unsupported, key+" "+g)
				}
			}
		case "comp-lzo":
			if a := strings.ToLower(arg(0)); a == "no" {
				// framing for "no compression" (a push may change it)
				c.CompLZO = true
				continue
			}
			return nil, errors.New(fatal["comp-lzo-yes"])
		case "compress":
			if a := strings.ToLower(arg(0)); a != "" && a != "stub" && a != "stub-v2" {
				return nil, errors.New(fatal["comp-lzo-yes"])
			}
		case "fragment":
			n, err := strconv.Atoi(arg(0))
			if err != nil || n < 0 {
				return nil, fmt.Errorf("line %d: fragment needs a size", lineNo)
			}
			if n > 0 && n < 576 {
				n = 576
			}
			c.Fragment = n
		case "dev-type":
			if strings.ToLower(arg(0)) == "tap" {
				return nil, errors.New(fatal["dev-type-tap"])
			}
		case "tls-crypt-v2":
			if a := arg(0); a != "" && a != "[inline]" {
				return nil, fmt.Errorf("line %d: tls-crypt-v2 needs the file %s: add it, or put the client key inline (<tls-crypt-v2>)", lineNo, baseName(a))
			}
			blocks["@tls-crypt-v2"] = "1"
		case "http-proxy", "socks-proxy":
			if len(args) < 1 {
				return nil, fmt.Errorf("line %d: %s without host", lineNo, key)
			}
			px := &Proxy{Type: strings.TrimSuffix(key, "-proxy"), Host: args[0], Port: 8080}
			if key == "socks-proxy" {
				px.Port = 1080
			}
			if a := arg(1); a != "" {
				n, err := strconv.Atoi(a)
				if err != nil || n < 1 || n > 65535 {
					return nil, fmt.Errorf("line %d: %s: invalid port", lineNo, key)
				}
				px.Port = n
			}
			if a := arg(2); key == "http-proxy" && a != "" && a != "[inline]" && a != "auto" && a != "auto-nct" {
				return nil, fmt.Errorf("line %d: http-proxy with a credentials file: put them inline (<http-proxy-user-pass>)", lineNo)
			}
			c.Proxy = px
		case "secret", "pkcs12":
			return nil, errors.New(fatal[key])
		case "ca", "cert", "key":
			if a := arg(0); a != "" && a != "[inline]" {
				return nil, fmt.Errorf("line %d: %s needs the file %s: add it, or put it inline (<%s>)", lineNo, key, baseName(a), key)
			}
		default:
			if !ignored[key] {
				c.Unsupported = append(c.Unsupported, key)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	for _, r := range rems {
		p := port
		if r.port != "" {
			n, err := strconv.Atoi(r.port)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("remote %s: invalid port %q", r.host, r.port)
			}
			p = n
		}
		pr := r.proto
		if pr == "" {
			pr = proto
		}
		norm, err := normProto(pr)
		if err != nil {
			return nil, err
		}
		c.Remotes = append(c.Remotes, Remote{Host: r.host, Port: p, Proto: norm})
	}
	if len(c.Remotes) == 0 {
		return nil, errors.New("no remote in the profile")
	}

	// data channel ciphers, like OpenVPN 2.6: the offer is data-ciphers (or
	// the AEAD defaults), AEAD first; "cipher" / data-ciphers-fallback is only
	// used with servers that do not negotiate (they push no cipher) and is
	// offered too, so a server limited to it (often AES-256-CBC) still works.
	for _, x := range dataCiphers {
		if supportedCipher(x) && !contains(c.Ciphers, x) {
			c.Ciphers = append(c.Ciphers, x)
		}
	}
	if len(c.Ciphers) == 0 && len(dataCiphers) > 0 {
		return nil, fmt.Errorf("no supported data cipher in data-ciphers %s (supported: %s)", strings.Join(dataCiphers, ":"), strings.Join(SupportedCiphers, ", "))
	}
	if len(dataCiphers) == 0 {
		c.Ciphers = append(c.Ciphers, "AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305")
	}
	if fallback != "" {
		cipher = fallback
	}
	if cipher != "" {
		if !supportedCipher(cipher) {
			return nil, fmt.Errorf("cipher %s is not supported (supported: %s)", cipher, strings.Join(SupportedCiphers, ", "))
		}
		c.Fallback = cipher
		if !contains(c.Ciphers, cipher) {
			c.Ciphers = append(c.Ciphers, cipher)
		}
	}
	// AEAD before CBC in the offer
	sort.SliceStable(c.Ciphers, func(a, b int) bool { return !isCBC(c.Ciphers[a]) && isCBC(c.Ciphers[b]) })

	ca, ok := blocks["ca"]
	if !ok {
		return nil, errors.New("<ca> is missing: the server certificate cannot be checked")
	}
	c.CA = x509.NewCertPool()
	if !c.CA.AppendCertsFromPEM([]byte(ca)) {
		return nil, errors.New("<ca>: no PEM certificate")
	}
	if cert, ok := blocks["cert"]; ok {
		c.Cert = []byte(cert)
	}
	if key, ok := blocks["key"]; ok {
		c.Key = []byte(key)
	}
	if up, ok := blocks["auth-user-pass"]; ok {
		lines := strings.Split(strings.TrimRight(up, "\n"), "\n")
		c.Username = strings.TrimSpace(lines[0])
		if len(lines) > 1 {
			c.Password = strings.TrimRight(lines[1], "\r")
		}
		c.AuthUserPass = true
	}
	if (c.Cert == nil) != (c.Key == nil) {
		return nil, errors.New("<cert> and <key> must be given together")
	}
	if c.Cert == nil && !c.AuthUserPass {
		return nil, errors.New("neither a client certificate (<cert>/<key>) nor auth-user-pass")
	}
	if c.Cert != nil {
		if b, _ := pem.Decode(c.Cert); b == nil {
			return nil, errors.New("<cert>: no PEM certificate")
		}
	}
	if s, ok := blocks["tls-crypt"]; ok || blocks["@tls-crypt"] != "" {
		if !ok {
			return nil, errors.New("tls-crypt without an inline <tls-crypt> key")
		}
		k, err := ParseStaticKey(s)
		if err != nil {
			return nil, fmt.Errorf("<tls-crypt>: %w", err)
		}
		c.TLSCrypt = k
	}
	if s, ok := blocks["tls-auth"]; ok || blocks["@tls-auth"] != "" {
		if !ok {
			return nil, errors.New("tls-auth without an inline <tls-auth> key")
		}
		k, err := ParseStaticKey(s)
		if err != nil {
			return nil, fmt.Errorf("<tls-auth>: %w", err)
		}
		c.TLSAuth = k
		if _, err := hmacSize(c.Auth); err != nil {
			return nil, err
		}
	}
	if s, ok := blocks["tls-crypt-v2"]; ok || blocks["@tls-crypt-v2"] != "" {
		if !ok {
			return nil, errors.New("tls-crypt-v2 without an inline <tls-crypt-v2> client key")
		}
		k, err := ParseTLSCryptV2Client(s)
		if err != nil {
			return nil, fmt.Errorf("<tls-crypt-v2>: %w", err)
		}
		c.TLSCryptV2 = k
	}
	if n := 0; true {
		for _, x := range []bool{c.TLSCrypt != nil, c.TLSCryptV2 != nil, c.TLSAuth != nil} {
			if x {
				n++
			}
		}
		if n > 1 {
			return nil, errors.New("only one of tls-auth, tls-crypt and tls-crypt-v2")
		}
	}
	if c.Proxy != nil {
		if up, ok := blocks["http-proxy-user-pass"]; ok {
			lines := strings.Split(strings.TrimRight(up, "\n"), "\n")
			c.Proxy.User = strings.TrimSpace(lines[0])
			if len(lines) > 1 {
				c.Proxy.Pass = strings.TrimRight(lines[1], "\r")
			}
		}
		for _, r := range c.Remotes {
			if r.Proto != "tcp" {
				return nil, fmt.Errorf("%s-proxy needs proto tcp (remote %s is %s)", c.Proxy.Type, r.Host, r.Proto)
			}
		}
	}
	if c.TLSCrypt != nil && c.TLSAuth != nil {
		return nil, errors.New("tls-auth and tls-crypt together")
	}
	if c.AuthUserPass && c.Username == "" {
		return nil, errors.New("auth-user-pass: user name and password missing (add <auth-user-pass>user\\npassword</auth-user-pass>)")
	}
	return c, nil
}

// tlsGroup maps OpenSSL group names to Go's.
func tlsGroup(name string) (tls.CurveID, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "x25519mlkem768":
		return tls.X25519MLKEM768, true
	case "x25519":
		return tls.X25519, true
	case "secp256r1", "prime256v1", "p-256":
		return tls.CurveP256, true
	case "secp384r1", "p-384":
		return tls.CurveP384, true
	case "secp521r1", "p-521":
		return tls.CurveP521, true
	}
	return 0, false
}

// IsPQ reports whether a key exchange group is post-quantum (hybrid).
func IsPQ(g tls.CurveID) bool { return g == tls.X25519MLKEM768 }

// GroupName is the OpenSSL-style name of a group ("X25519MLKEM768").
func GroupName(g tls.CurveID) string {
	switch g {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "secp256r1"
	case tls.CurveP384:
		return "secp384r1"
	case tls.CurveP521:
		return "secp521r1"
	case 0:
		return ""
	}
	return g.String()
}

func normProto(p string) (string, error) {
	switch strings.ToLower(p) {
	case "udp", "udp4", "udp6":
		return "udp", nil
	case "tcp", "tcp4", "tcp6", "tcp-client", "tcp4-client", "tcp6-client":
		return "tcp", nil
	}
	return "", fmt.Errorf("proto %q is not supported (udp or tcp)", p)
}

// SupportedCiphers are the data channel ciphers of this client.
var SupportedCiphers = []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305", "AES-256-CBC", "AES-192-CBC", "AES-128-CBC"}

func supportedCipher(c string) bool { return contains(SupportedCiphers, c) }

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// splitArgs splits a directive line, honouring double quotes.
func splitArgs(line string) []string {
	var out []string
	var b strings.Builder
	inQ, have := false, false
	for _, r := range line {
		switch {
		case r == '"':
			inQ = !inQ
			have = true
		case (r == ' ' || r == '\t') && !inQ:
			if have {
				out = append(out, b.String())
				b.Reset()
				have = false
			}
		case (r == '#' || r == ';') && !inQ && !have:
			return append(out, "")[:len(out)]
		default:
			b.WriteRune(r)
			have = true
		}
	}
	if have {
		out = append(out, b.String())
	}
	if len(out) == 0 {
		out = []string{""}
	}
	return out
}
