// Package wgquick converts wg-quick files ([Interface]/[Peer]) to WireGuard
// UAPI text.
//
// Providers hand out wg-quick files. MPVPN talks UAPI to wireguard-go, so those
// files used to need hand conversion. Any conf that contains an [Interface] or
// [Peer] section is now converted on the fly:
//
//   - IPv4 only (IPv6 is disabled on MPVPN hosts): IPv6 Address entries and
//     AllowedIPs are dropped; a peer left without IPv4 AllowedIPs is an error.
//   - Address gives the uplink's local_ip when none is set.
//   - DNS gives the provider's resolver (IPv4 only); MPVPN sends the queries
//     of this uplink there, inside the tunnel.
//   - MTU, Table, FwMark and Pre/PostUp/Down are wg-quick (host) settings and
//     are ignored: MPVPN does its own routing and fwmark.
//   - AmneziaWG files (awg-quick: Jc, Jmin, Jmax, S1–S4, H1–H4, I1–I5 and the
//     AWG 3 keys in [Interface]) are recognised: File.AWG holds the UAPI
//     lines for amneziawg-go (device keys, before the first peer),
//     IsAmneziaWG tells the uplink to run amneziawg-go instead of wireguard-go.
package wgquick

import (
	"bufio"
	"fmt"
	"net/netip"
	"strings"
)

// PQMark starts the comment line MPVPN writes above a PresharedKey it agreed
// itself with a post-quantum KEM; the KEM's name follows.
const PQMark = "# PQ-KEM: "

// PQKEM returns the KEM of a marked PresharedKey ("" = none, or a PSK of
// unknown origin).
func PQKEM(conf string) string {
	kem := ""
	for _, l := range strings.Split(Normalize(conf), "\n") {
		l = strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(l, PQMark); ok {
			kem = strings.TrimSpace(v)
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok && kem != "" && strings.EqualFold(strings.TrimSpace(k), "PresharedKey") && strings.TrimSpace(v) != "" {
			return kem
		}
		kem = "" // the mark counts for the next line only
	}
	return ""
}

// Normalize cleans text pasted from phones, notes apps, mail or chat
// programs: \r\n, \r and the Unicode line/paragraph separators (iOS Notes
// copies lines with U+2028) become \n; non-breaking and other Unicode spaces
// become ' '; invisible characters (BOM, zero-width space/joiner, soft
// hyphen) are removed. A clean file is returned unchanged.
func Normalize(conf string) string {
	clean := true
	for _, r := range conf {
		if r == '\r' || r > 0x7e {
			clean = false
			break
		}
	}
	if clean {
		return conf
	}
	var b strings.Builder
	b.Grow(len(conf))
	rs := []rune(conf)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r == '\r':
			if i+1 < len(rs) && rs[i+1] == '\n' {
				continue
			}
			b.WriteByte('\n')
		case r == 0x2028 || r == 0x2029 || r == 0x85:
			b.WriteByte('\n')
		case r == 0xA0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200A) || r == 0x202F || r == 0x205F || r == 0x3000:
			b.WriteByte(' ')
		case r == 0xFEFF || r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xAD:
			// invisible: drop
		case r == 0xFF1D: // fullwidth '='
			b.WriteByte('=')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Is reports whether conf is in wg-quick format.
func Is(conf string) bool {
	conf = Normalize(conf)
	for _, line := range strings.Split(conf, "\n") {
		t := strings.ToLower(strings.TrimSpace(line))
		if t == "[interface]" || t == "[peer]" {
			return true
		}
	}
	return false
}

// File is a parsed wg-quick file.
type File struct {
	UAPI    string       // UAPI text for wireguard-go (keys still base64); with AWG lines for amneziawg-go
	LocalIP netip.Addr   // first IPv4 of Address, if any
	DNS     []netip.Addr // IPv4 resolvers of the DNS line (search domains dropped)
	// AWG: AmneziaWG device settings as UAPI lines (jc=4, h1=…), only those
	// that are set and not 0 – empty for plain WireGuard.
	AWG []string
	// AWGIgnored: AmneziaWG 1.5 keys the current protocol dropped (J1–J3, Itime).
	AWGIgnored []string
	// AmneziaWG: the file needs amneziawg-go (len(AWG) > 0); the UAPI then
	// contains keys plain wireguard-go rejects (jc, s1, h1, i1 …).
	AmneziaWG bool
}

// awgKeys maps the awg-quick [Interface] keys (lower case) to the UAPI keys
// of amneziawg-go (AWG 1.0, 2.0 and 3).
var awgKeys = map[string]string{
	"jc": "jc", "jmin": "jmin", "jmax": "jmax",
	"s1": "s1", "s2": "s2", "s3": "s3", "s4": "s4",
	"h1": "h1", "h2": "h2", "h3": "h3", "h4": "h4",
	"i1": "i1", "i2": "i2", "i3": "i3", "i4": "i4", "i5": "i5",
	"headerprotectionkey":    "header_protection_key",
	"contentpaddingaddition": "content_padding_addition",
	"rekeyaftertime":         "rekey_after_time",
	"rekeytimeout":           "rekey_timeout",
	"rejectaftertime":        "reject_after_time",
	"keepalivetimeout":       "keepalive_timeout",
	"maxhandshakeattempts":   "max_handshake_attempts",
	"randomtrailers":         "random_trailers",
	"disablecookies":         "disable_cookies",
}

// awg15Only: AmneziaWG 1.5 keys without a successor in the current protocol.
var awg15Only = map[string]bool{"j1": true, "j2": true, "j3": true, "itime": true}

// awgSet: a value that changes something (0, empty and "(off)" mean unset;
// the Amnezia app writes Jc = 0 … for plain WireGuard servers).
func awgSet(v string) bool {
	v = strings.TrimSpace(v)
	return v != "" && v != "0" && !strings.EqualFold(v, "(off)") && !strings.EqualFold(v, "false")
}

// IsAmneziaWG reports whether conf is a wg-quick file with AmneziaWG settings
// (other than 0) in its [Interface] section. It only looks at the keys; a
// broken file is reported by Parse. All values 0 = plain WireGuard.
func IsAmneziaWG(conf string) bool {
	conf = Normalize(conf)
	section := ""
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(line)
			continue
		}
		if section != "[interface]" {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			if _, awg := awgKeys[strings.ToLower(strings.TrimSpace(k))]; awg && awgSet(v) {
				return true
			}
		}
	}
	return false
}

// IsAmnezia is IsAmneziaWG (older name).
func IsAmnezia(conf string) bool { return IsAmneziaWG(conf) }

// Parse converts a wg-quick file to UAPI.
func Parse(conf string) (*File, error) {
	var (
		out     []string
		res     File
		section string
		peers   int
		peerV4  bool
		havePK  bool
	)
	endPeer := func() error {
		if section == "peer" && !peerV4 {
			return fmt.Errorf("wg-quick: [Peer] %d has no IPv4 AllowedIPs (IPv6 is disabled on MPVPN hosts)", peers)
		}
		return nil
	}
	sc := bufio.NewScanner(strings.NewReader(Normalize(conf)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			if err := endPeer(); err != nil {
				return nil, err
			}
			switch strings.ToLower(line) {
			case "[interface]":
				section = "interface"
			case "[peer]":
				section = "peer"
				peers++
				peerV4 = false
			case "[obfuscation]":
				section = "obfuscation" // MPVPN extension, read by the uplink
			case "[rotation]":
				section = "rotation" // MPVPN extension: alternative peers for rotation
			case "[transport]":
				section = "transport" // MPVPN extension: Shadowsocks/SOCKS5 wrapper, auto-fallback
			default:
				return nil, fmt.Errorf("wg-quick: unknown section %s", line)
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("wg-quick: line without '=': %q", line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				out = append([]string{"private_key=" + val}, out...)
				havePK = true
			case "listenport":
				out = append(out, "listen_port="+val)
			case "address":
				for _, a := range splitList(val) {
					p, err := netip.ParsePrefix(a)
					if err != nil {
						ip, err2 := netip.ParseAddr(a)
						if err2 != nil {
							return nil, fmt.Errorf("wg-quick: Address %q: %v", a, err)
						}
						p = netip.PrefixFrom(ip, ip.BitLen())
					}
					if ip := p.Addr().Unmap(); ip.Is4() && !res.LocalIP.IsValid() {
						res.LocalIP = ip
					}
				}
			case "dns":
				for _, a := range splitList(val) {
					if ip, err := netip.ParseAddr(a); err == nil && ip.Unmap().Is4() {
						res.DNS = append(res.DNS, ip.Unmap())
					}
				}
			default:
				if u, ok := awgKeys[key]; ok {
					if awgSet(val) {
						res.AWG = append(res.AWG, u+"="+val)
					}
				} else if awg15Only[key] && val != "" {
					res.AWGIgnored = append(res.AWGIgnored, key)
				}
			}
			// MTU, Table, FwMark, SaveConfig, Pre/PostUp/Down: host-side, ignored.
		case "peer":
			switch key {
			case "publickey":
				out = append(out, "public_key="+val)
			case "presharedkey":
				out = append(out, "preshared_key="+val)
			case "endpoint":
				out = append(out, "endpoint="+val)
			case "persistentkeepalive":
				out = append(out, "persistent_keepalive_interval="+val)
			case "allowedips":
				for _, a := range splitList(val) {
					p, err := netip.ParsePrefix(a)
					if err != nil {
						return nil, fmt.Errorf("wg-quick: AllowedIPs %q: %v", a, err)
					}
					if p.Addr().Unmap().Is4() {
						out = append(out, "allowed_ip="+p.Masked().String())
						peerV4 = true
					}
				}
			}
		case "obfuscation", "rotation", "transport": // read by the uplink / the rotation, not by wg
		default:
			return nil, fmt.Errorf("wg-quick: %q outside [Interface]/[Peer]", line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if err := endPeer(); err != nil {
		return nil, err
	}
	if !havePK {
		return nil, fmt.Errorf("wg-quick: [Interface] has no PrivateKey")
	}
	if peers == 0 {
		return nil, fmt.Errorf("wg-quick: no [Peer]")
	}
	res.AmneziaWG = len(res.AWG) > 0
	if len(res.AWG) > 0 {
		// device settings belong before the first peer, after private_key
		// (and listen_port, which may follow later in the file – order of
		// device keys does not matter to amneziawg-go)
		head := out[:1]
		rest := append([]string{}, out[1:]...)
		out = append(append(append([]string{}, head...), res.AWG...), rest...)
	}
	res.UAPI = strings.Join(out, "\n")
	return &res, nil
}

func splitList(v string) []string {
	var out []string
	for _, f := range strings.Split(v, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// LocalIP returns the local IPv4 of a wg-quick conf (its Address), so
// local_ip can be left empty for imported files.
func LocalIP(conf string) (netip.Addr, bool) {
	if !Is(conf) {
		return netip.Addr{}, false
	}
	q, err := Parse(conf)
	if err != nil || !q.LocalIP.IsValid() {
		return netip.Addr{}, false
	}
	return q.LocalIP, true
}
