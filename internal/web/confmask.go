package web

import (
	"regexp"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
)

// ikeKind folds the accepted spellings of a secret key to "password"/"psk".
func ikeKind(k string) string {
	switch strings.ToLower(k) {
	case "psk", "presharedkey":
		return "psk"
	}
	return "password"
}

// The admin UI shows the whole WireGuard config when an uplink is edited, but
// the private key only on request: the line keeps its place and shows
// keyMask, and a PUT that still contains keyMask gets the stored key back.
const keyMask = "•••••••• (gespeichert / stored)"

var (
	wgQuickKey = regexp.MustCompile(`(?im)^(\s*PrivateKey\s*=\s*)(\S+)\s*$`)
	uapiKey    = regexp.MustCompile(`(?im)^(\s*private_key\s*=\s*)(\S+)\s*$`)
	// OpenVPN: secrets are inline blocks; <auth-user-pass> keeps the user
	// name visible and hides only the password line.
	ovpnSecret = regexp.MustCompile(`(?is)(<(key|tls-crypt|tls-auth|tls-crypt-v2)>\s*\n)(.*?)(\n?</(?:key|tls-crypt|tls-auth|tls-crypt-v2)>)`)
	ovpnPass   = regexp.MustCompile(`(?is)(<auth-user-pass>\s*\n[^\n]*\n)([^\n]*)(\n?</auth-user-pass>)`)
	// IPsec/IKEv2 profile: Password / PSK lines (the user name stays visible).
	ikeSecret = regexp.MustCompile(`(?im)^(\s*(password|pass|eappassword|psk|presharedkey)\s*=\s*)(.*?)\s*$`)
)

func maskConf(conf string) string {
	if ikev2conf.IsProfile(conf) {
		return ikeSecret.ReplaceAllString(conf, "${1}"+keyMask)
	}
	conf = maskMore(conf)
	conf = wgQuickKey.ReplaceAllString(conf, "${1}"+keyMask)
	conf = uapiKey.ReplaceAllString(conf, "${1}"+keyMask)
	conf = ovpnSecret.ReplaceAllString(conf, "${1}"+keyMask+"${4}")
	return ovpnPass.ReplaceAllString(conf, "${1}"+keyMask+"${3}")
}

// unmaskOVPN puts stored OpenVPN secrets back into blocks that still show
// the mask.
func unmaskOVPN(edited, stored string) string {
	secrets := map[string]string{}
	for _, m := range ovpnSecret.FindAllStringSubmatch(stored, -1) {
		secrets[strings.ToLower(m[2])] = m[3]
	}
	edited = ovpnSecret.ReplaceAllStringFunc(edited, func(block string) string {
		m := ovpnSecret.FindStringSubmatch(block)
		if strings.TrimSpace(m[3]) != keyMask {
			return block
		}
		if v, ok := secrets[strings.ToLower(m[2])]; ok {
			return m[1] + v + m[4]
		}
		return block
	})
	if pm := ovpnPass.FindStringSubmatch(stored); pm != nil {
		edited = ovpnPass.ReplaceAllStringFunc(edited, func(block string) string {
			m := ovpnPass.FindStringSubmatch(block)
			if strings.TrimSpace(m[2]) != keyMask {
				return block
			}
			return m[1] + pm[2] + m[3]
		})
	}
	return edited
}

// unmaskConf puts the stored private key back where the edited conf still
// has the mask.
func unmaskConf(edited, stored string) string {
	if !strings.Contains(edited, keyMask) {
		return edited
	}
	if ikev2conf.IsProfile(stored) {
		secrets := map[string]string{}
		for _, m := range ikeSecret.FindAllStringSubmatch(stored, -1) {
			secrets[ikeKind(m[2])] = m[3]
		}
		return ikeSecret.ReplaceAllStringFunc(edited, func(line string) string {
			m := ikeSecret.FindStringSubmatch(line)
			if strings.TrimSpace(m[3]) != keyMask {
				return line
			}
			if v, ok := secrets[ikeKind(m[2])]; ok {
				return m[1] + v
			}
			return line
		})
	}
	if strings.Contains(stored, "</") {
		edited = unmaskOVPN(edited, stored)
		if !strings.Contains(edited, keyMask) {
			return edited
		}
	}
	edited = unmaskMore(edited, stored)
	if !strings.Contains(edited, keyMask) {
		return edited
	}
	key := ""
	if m := wgQuickKey.FindStringSubmatch(stored); m != nil {
		key = m[2]
	} else if m := uapiKey.FindStringSubmatch(stored); m != nil {
		key = m[2]
	}
	if key == "" {
		return edited
	}
	return strings.ReplaceAll(edited, keyMask, key)
}

// More secrets in a wg-quick file, masked the same way: per-peer
// PresharedKey, the AmneziaWG HeaderProtectionKey, the [Obfuscation] Token,
// the [Client] Token/Password (provider clients),
// and the passwords inside the [Transport] URLs (ss://method:PASS@host,
// SIP002 ss://BASE64@host, socks5://user:PASS@host). Host and method stay
// visible. Each kind is restored by position from the stored conf.
var (
	lineSecret = regexp.MustCompile(`(?im)^(\s*(presharedkey|preshared_key|headerprotectionkey|header_protection_key|token|authkey|auth_key|password)[ \t]*=[ \t]*)(.+?)[ \t]*$`)
	urlSecret  = regexp.MustCompile(`(?im)^(\s*(shadowsocks|ss|socks5|socks)[ \t]*=[ \t]*)(.+?)[ \t]*$`)
)

func secretKind(k string) string {
	k = strings.ToLower(strings.ReplaceAll(k, "_", ""))
	switch k {
	case "ss":
		return "shadowsocks"
	case "socks":
		return "socks5"
	}
	return k
}

// splitURLSecret returns url split around its secret: prefix, secret, suffix
// (secret "" = none, e.g. socks5 without a password).
func splitURLSecret(u string) (string, string, string) {
	i := strings.Index(u, "://")
	at := strings.LastIndex(u, "@")
	if i < 0 || at < i+3 {
		return u, "", ""
	}
	info := u[i+3 : at]
	if c := strings.Index(info, ":"); c >= 0 {
		return u[:i+3+c+1], info[c+1:], u[at:]
	}
	if strings.HasPrefix(strings.ToLower(u), "ss://") { // SIP002: base64(method:password)
		return u[:i+3], info, u[at:]
	}
	return u, "", ""
}

func maskMore(conf string) string {
	conf = lineSecret.ReplaceAllString(conf, "${1}"+keyMask)
	return urlSecret.ReplaceAllStringFunc(conf, func(line string) string {
		m := urlSecret.FindStringSubmatch(line)
		pre, sec, post := splitURLSecret(m[3])
		if sec == "" {
			return line
		}
		return m[1] + pre + keyMask + post
	})
}

func unmaskMore(edited, stored string) string {
	byKind := map[string][]string{}
	for _, m := range lineSecret.FindAllStringSubmatch(stored, -1) {
		k := secretKind(m[2])
		byKind[k] = append(byKind[k], m[3])
	}
	urls := map[string][]string{}
	for _, m := range urlSecret.FindAllStringSubmatch(stored, -1) {
		_, sec, _ := splitURLSecret(m[3])
		k := secretKind(m[2])
		urls[k] = append(urls[k], sec)
	}
	seen := map[string]int{}
	edited = lineSecret.ReplaceAllStringFunc(edited, func(line string) string {
		m := lineSecret.FindStringSubmatch(line)
		k := secretKind(m[2])
		n := seen[k]
		seen[k]++
		if strings.TrimSpace(m[3]) != keyMask || n >= len(byKind[k]) {
			return line
		}
		return m[1] + byKind[k][n]
	})
	useen := map[string]int{}
	return urlSecret.ReplaceAllStringFunc(edited, func(line string) string {
		m := urlSecret.FindStringSubmatch(line)
		k := secretKind(m[2])
		n := useen[k]
		useen[k]++
		if !strings.Contains(m[3], keyMask) || n >= len(urls[k]) || urls[k][n] == "" {
			return line
		}
		return m[1] + strings.Replace(m[3], keyMask, urls[k][n], 1)
	})
}
