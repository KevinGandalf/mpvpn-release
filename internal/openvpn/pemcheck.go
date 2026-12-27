package openvpn

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Certificates and keys get damaged on their way into a profile: cut off when
// copied, wrapped by a mail program, dashes "corrected" by an editor. OpenSSL
// and Go then only say "no PEM data". repairPEM undoes what is unambiguous and
// names the place of everything else.

const staticKeyType = "OpenVPN Static key V1"

var (
	pemMarker = regexp.MustCompile(`-{2,}[ \t]*(BEGIN|END)[ \t]+([A-Za-z0-9](?:[A-Za-z0-9 ]|-[A-Za-z0-9])*?)[ \t]*-{2,}`)
	// something that was meant to be a marker line
	pemBroken = regexp.MustCompile(`(?m)^[ \t]*(-+[ \t]*(BEGIN|END)\b|(BEGIN|END)[ \t][A-Za-z0-9 -]*(CERTIFICATE|KEY|key|V1)[ \t]*-+)`)
	pemHeader = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*:`)
	pemClean  = strings.NewReplacer("\r\n", "\n", "\r", "\n", `\r\n`, "\n", `\n`, "\n",
		"\u2013", "--", "\u2014", "--", "\u2010", "-", "\u2011", "-", "\u2212", "-",
		"\u00a0", " ", "\u200b", "", "\ufeff", "")
)

// repairPEM checks the PEM syntax of a file or block and returns its PEM
// blocks cleanly formatted. Text without any marker is returned unchanged
// with found = false (e.g. a DER file).
func repairPEM(name, text string) (out string, found bool, err error) {
	s := pemClean.Replace(text)
	lineOf := func(pos int) int { return strings.Count(s[:pos], "\n") + 1 }
	marks := pemMarker.FindAllStringSubmatchIndex(s, -1)

	// what looks like a marker but is none
	rest := []byte(s)
	for _, m := range marks {
		for i := m[0]; i < m[1]; i++ {
			rest[i] = ' '
		}
	}
	if m := pemBroken.FindIndex(rest); m != nil {
		return "", true, fmt.Errorf("%s: line %d: damaged BEGIN/END line (five dashes on each side expected)", name, lineOf(m[0]))
	}
	if len(marks) == 0 {
		return text, false, nil
	}

	var b strings.Builder
	for i := 0; i < len(marks); i++ {
		m := marks[i]
		typ := s[m[4]:m[5]]
		if s[m[2]:m[3]] == "END" {
			return "", true, fmt.Errorf("%s: line %d: END %s without a BEGIN line", name, lineOf(m[0]), typ)
		}
		if i+1 == len(marks) || s[marks[i+1][2]:marks[i+1][3]] != "END" || !strings.EqualFold(s[marks[i+1][4]:marks[i+1][5]], typ) {
			return "", true, fmt.Errorf("%s: line %d: BEGIN %s has no matching END line – the file is incomplete", name, lineOf(m[0]), typ)
		}
		block, err := repairBlock(name, typ, s[m[1]:marks[i+1][0]], lineOf(m[0]))
		if err != nil {
			return "", true, err
		}
		b.WriteString(block)
		i++ // the END marker
	}
	return b.String(), true, nil
}

func repairBlock(name, typ, body string, line int) (string, error) {
	static := strings.EqualFold(typ, staticKeyType)
	damaged := fmt.Errorf("%s: the %s block starting at line %d is incomplete or damaged", name, typ, line)
	headers := map[string]string{}
	var data strings.Builder
	for n, l := range strings.Split(body, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || (static && l[0] == '#') {
			continue
		}
		if !static && data.Len() == 0 && pemHeader.MatchString(l) {
			k, v, _ := strings.Cut(l, ":")
			headers[k] = strings.TrimSpace(v)
			continue
		}
		for _, r := range l {
			switch {
			case r == ' ' || r == '\t':
				continue
			case static && strings.ContainsRune("0123456789abcdefABCDEF", r),
				!static && (r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '/' || r == '='):
				data.WriteRune(r)
			default:
				return "", fmt.Errorf("%s: line %d: invalid character %q in the %s block", name, line+n, r, typ)
			}
		}
	}
	if static {
		h := data.String()
		if len(h) != 512 {
			return "", damaged
		}
		var b strings.Builder
		b.WriteString("-----BEGIN " + staticKeyType + "-----\n")
		for i := 0; i < len(h); i += 32 {
			b.WriteString(h[i:i+32] + "\n")
		}
		b.WriteString("-----END " + staticKeyType + "-----\n")
		return b.String(), nil
	}
	der, err := base64.StdEncoding.DecodeString(data.String())
	if err != nil || len(der) == 0 {
		return "", damaged
	}
	if typ == "X509 CERTIFICATE" {
		typ = "CERTIFICATE" // old spelling Go does not read
	}
	out := pem.EncodeToMemory(&pem.Block{Type: typ, Headers: headers, Bytes: der})
	if out == nil {
		return "", damaged
	}
	return string(out), nil
}

// checkPrivateKey makes sure a PEM private key can be used.
func checkPrivateKey(name string, b *pem.Block) error {
	if strings.HasPrefix(b.Type, "ENCRYPTED ") || strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED") {
		return fmt.Errorf("%s: the private key is protected with a passphrase – remove it first (openssl pkey -in … -out …)", name)
	}
	if _, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
		return nil
	}
	if _, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return nil
	}
	if _, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
		return nil
	}
	return fmt.Errorf("%s: the private key is damaged or of an unsupported type", name)
}

// CheckCerts checks the format of the certificates and keys a profile has
// inline: PEM syntax, readable contents, the right kind in each block and a
// certificate that matches its key. It returns the profile with cleanly
// formatted blocks, and warnings for what may still work (expired
// certificates). Blocks that are missing are Parse's business.
func CheckCerts(profile string) (string, []string, error) {
	lines := splitProfile(profile)
	var warnings []string
	changed := false
	for i, l := range lines {
		if !contains(fileDirectives, l.block) {
			continue
		}
		name := "<" + l.block + ">"
		first, body, _ := strings.Cut(l.text, "\n")
		j := strings.LastIndex(body, "\n")
		if j < 0 {
			return "", nil, fmt.Errorf("%s: the block is empty", name)
		}
		body, last := body[:j], body[j+1:]
		if strings.TrimSpace(body) == "" {
			return "", nil, fmt.Errorf("%s: the block is empty", name)
		}
		fixed, _, err := repairPEM(name, body)
		if err != nil {
			return "", nil, err
		}
		w, err := checkBlock(l.block, name, fixed)
		if err != nil {
			return "", nil, err
		}
		warnings = append(warnings, w...)
		if strings.TrimSpace(fixed) != strings.TrimSpace(strings.ReplaceAll(body, "\r\n", "\n")) {
			lines[i].text = first + "\n" + strings.TrimRight(fixed, "\n") + "\n" + last
			changed = true
		}
	}
	if changed {
		text := make([]string, len(lines))
		for i, l := range lines {
			text[i] = l.text
		}
		profile = strings.Join(text, "\n")
	}
	return profile, warnings, checkKeyPair(profile)
}

func checkBlock(directive, name, text string) ([]string, error) {
	switch directive {
	case "tls-auth", "tls-crypt":
		if _, err := ParseStaticKey(text); err != nil {
			return nil, fmt.Errorf("%s: contains no OpenVPN static key", name)
		}
		return nil, nil
	case "tls-crypt-v2":
		if _, err := ParseTLSCryptV2Client(text); err != nil {
			return nil, fmt.Errorf("%s: contains no tls-crypt-v2 client key", name)
		}
		return nil, nil
	}
	var warnings []string
	var bad error
	certs, keys := 0, 0
	for rest := []byte(text); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		switch {
		case b.Type == "CERTIFICATE":
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				bad = errors.Join(bad, err)
				continue
			}
			certs++
			warnings = append(warnings, certDates(name, c, time.Now())...)
		case strings.HasSuffix(b.Type, pemPrivateKey):
			keys++
			if err := checkPrivateKey(name, b); directive == "key" && err != nil {
				return nil, err
			}
		}
	}
	switch {
	case directive == "key" && keys == 0:
		return nil, fmt.Errorf("%s: contains no private key", name)
	case directive == "key":
		return nil, nil
	case bad != nil && (certs == 0 || directive == "cert"):
		return nil, fmt.Errorf("%s: the certificate is damaged (%v)", name, bad)
	case certs == 0:
		return nil, fmt.Errorf("%s: contains no certificate", name)
	case bad != nil:
		warnings = append(warnings, name+": one of several certificates is unreadable and is skipped")
	}
	return warnings, nil
}

func certDates(name string, c *x509.Certificate, now time.Time) []string {
	switch {
	case now.After(c.NotAfter):
		return []string{fmt.Sprintf("%s: the certificate expired on %s", name, c.NotAfter.Format("2006-01-02"))}
	case now.Before(c.NotBefore):
		return []string{fmt.Sprintf("%s: the certificate is not valid before %s", name, c.NotBefore.Format("2006-01-02"))}
	}
	return nil
}
