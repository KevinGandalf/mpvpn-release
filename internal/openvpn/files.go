package openvpn

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Some providers (CyberGhost, many company servers) deliver the profile and
// its certificates as separate files: "ca ca.crt", "cert client.crt",
// "key client.key", "tls-auth ta.key 1". MPVPN stores one self-contained
// profile, so WithFiles puts the contents of those files inline.

// File is a certificate or key file that belongs to a profile.
type File struct {
	Name string
	Data []byte
}

// FileRef is a directive of a profile that names a separate file.
type FileRef struct {
	Directive string // "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"
	Name      string // file name without its path ("" = the profile names none)
}

// Label is what the user has to look for: the file name, else the directive.
func (r FileRef) Label() string {
	if r.Name == "" {
		return r.Directive
	}
	return r.Name
}

// fileDirectives can be given as a file or as an inline block.
var fileDirectives = []string{"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"}

const pemPrivateKey = "PRIVATE KEY"

// profileLine is one line of a profile outside of inline blocks, or a whole
// inline block (block != "", text includes its tags).
type profileLine struct {
	text  string
	block string
	key   string
	args  []string
}

func splitProfile(text string) []profileLine {
	var out []profileLine
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		if l == "" || l[0] == '#' || l[0] == ';' {
			out = append(out, profileLine{text: lines[i]})
			continue
		}
		if strings.HasPrefix(l, "<") && strings.HasSuffix(l, ">") && !strings.HasPrefix(l, "</") {
			name := strings.ToLower(l[1 : len(l)-1])
			end := i + 1
			for end < len(lines) && strings.ToLower(strings.TrimSpace(lines[end])) != "</"+name+">" {
				end++
			}
			if end < len(lines) {
				out = append(out, profileLine{text: strings.Join(lines[i:end+1], "\n"), block: name})
				i = end
				continue
			}
		}
		f := splitArgs(l)
		out = append(out, profileLine{text: lines[i], key: strings.ToLower(strings.TrimPrefix(f[0], "--")), args: f[1:]})
	}
	return out
}

// baseName is the last element of a path written on any system.
func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		p = p[i+1:]
	}
	return p
}

// fileState returns the files the profile names and the blocks it has inline.
func fileState(lines []profileLine) (refs map[string]string, inline map[string]bool) {
	refs, inline = map[string]string{}, map[string]bool{}
	for _, l := range lines {
		if l.block != "" {
			inline[l.block] = true
			continue
		}
		if contains(fileDirectives, l.key) && len(l.args) > 0 && l.args[0] != "" && l.args[0] != "[inline]" {
			refs[l.key] = baseName(l.args[0])
		}
	}
	return refs, inline
}

// MissingFiles lists the files a profile needs besides itself: those it names
// without having them inline, and the CA when the profile has none at all.
func MissingFiles(profile string) []FileRef {
	refs, inline := fileState(splitProfile(profile))
	var out []FileRef
	for _, d := range fileDirectives {
		if inline[d] {
			continue
		}
		if name, ok := refs[d]; ok || d == "ca" {
			out = append(out, FileRef{Directive: d, Name: name})
		}
	}
	return out
}

// FirstRemote returns the first server of a profile that may still be
// incomplete ("" = none); used for previews.
func FirstRemote(profile string) string {
	port, proto := "1194", "udp"
	var rem []string
	for _, l := range splitProfile(profile) {
		if len(l.args) == 0 {
			continue
		}
		switch l.key {
		case "port", "rport":
			port = l.args[0]
		case "proto":
			proto = l.args[0]
		case "remote":
			if rem == nil {
				rem = l.args
			}
		}
	}
	if rem == nil {
		return ""
	}
	if len(rem) > 1 {
		port = rem[1]
	}
	if len(rem) > 2 {
		proto = rem[2]
	}
	if p, err := normProto(proto); err == nil {
		proto = p
	}
	return proto + "://" + rem[0] + ":" + port
}

// filePart is what one file can be used for.
type filePart struct {
	file string
	body string
}

// classify reads a file and says which directives it can fill. Certificates
// are told apart by their content (CA or not); the names in the profile and
// the usual names (ca.crt, client.crt) come first.
func classify(f File, refs map[string]string) (map[string]string, error) {
	name := baseName(f.Name)
	text, isPEM, err := repairPEM(name, string(f.Data))
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	if strings.Contains(text, "-----BEGIN "+staticKeyType+"-----") {
		out["tls-auth"], out["tls-crypt"] = text, text
		return out, nil
	}
	var certs, keys bytes.Buffer
	var parsed []*x509.Certificate
	if !isPEM {
		// DER: a single certificate without PEM armour
		c, err := x509.ParseCertificate(f.Data)
		if err != nil {
			return nil, fmt.Errorf("%s: neither a certificate nor a key (PEM or DER)", name)
		}
		parsed = append(parsed, c)
		_ = pem.Encode(&certs, &pem.Block{Type: "CERTIFICATE", Bytes: f.Data})
	}
	var bad error
	for rest := []byte(text); isPEM; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		switch {
		case b.Type == "CERTIFICATE":
			// CheckCerts reports a single unreadable one in a CA bundle
			_ = pem.Encode(&certs, b)
			if c, err := x509.ParseCertificate(b.Bytes); err != nil {
				bad = err
			} else {
				parsed = append(parsed, c)
			}
		case strings.HasSuffix(b.Type, pemPrivateKey):
			if err := checkPrivateKey(name, b); err != nil {
				return nil, err
			}
			_ = pem.Encode(&keys, b)
		case strings.EqualFold(b.Type, "OpenVPN tls-crypt-v2 client key"):
			out["tls-crypt-v2"] = string(pem.EncodeToMemory(b))
		}
	}
	if bad != nil && len(parsed) == 0 {
		return nil, fmt.Errorf("%s: the certificate is damaged (%v)", name, bad)
	}
	if keys.Len() > 0 {
		out["key"] = keys.String()
	}
	if len(parsed) == 0 && len(out) == 0 {
		return nil, fmt.Errorf("%s: neither a certificate nor a key (PEM or DER)", name)
	}
	if len(parsed) > 0 {
		out[certDirective(name, parsed, refs)] = certs.String()
	}
	return out, nil
}

// certDirective decides between "ca" and "cert" for a certificate file.
func certDirective(name string, certs []*x509.Certificate, refs map[string]string) string {
	isCA, isCert := strings.EqualFold(refs["ca"], name), strings.EqualFold(refs["cert"], name)
	if isCA != isCert {
		if isCA {
			return "ca"
		}
		return "cert"
	}
	stem, _, _ := strings.Cut(strings.ToLower(name), ".")
	switch stem {
	case "ca":
		return "ca"
	case "client", "cert":
		return "cert"
	}
	for _, c := range certs {
		// old CAs have no basic constraints but are self-signed
		if !c.IsCA && !bytes.Equal(c.RawIssuer, c.RawSubject) {
			return "cert"
		}
	}
	return "ca"
}

// WithFiles puts certificate and key files inline into a profile and returns
// it with the names of the files used. With replace, files also take the place
// of what the profile already has inline (new certificates for an existing
// uplink); without, they only fill what is missing, so one set of files can be
// offered to several profiles.
func WithFiles(profile string, files []File, replace bool) (string, []string, error) {
	if len(files) == 0 {
		return profile, nil, nil
	}
	lines := splitProfile(profile)
	refs, inline := fileState(lines)
	want := map[string]bool{}
	for _, m := range MissingFiles(profile) {
		want[m.Directive] = true
	}
	if !replace && len(want) == 0 {
		return profile, nil, nil
	}

	have := map[string][]filePart{}
	static := ""
	for _, f := range files {
		parts, err := classify(f, refs)
		if err != nil {
			return "", nil, err
		}
		for d, body := range parts {
			have[d] = append(have[d], filePart{file: baseName(f.Name), body: body})
		}
		if parts["tls-auth"] != "" {
			static = baseName(f.Name)
		}
	}
	if replace {
		for _, d := range fileDirectives {
			switch d {
			case "tls-auth", "tls-crypt": // same key format: the profile says which
				_, ref := refs[d]
				want[d] = want[d] || (static != "" && (ref || inline[d]))
			default:
				want[d] = want[d] || len(have[d]) > 0
			}
		}
		if static != "" && !want["tls-auth"] && !want["tls-crypt"] {
			return "", nil, fmt.Errorf("%s: the profile uses neither tls-auth nor tls-crypt", static)
		}
	}

	blocks := map[string]string{}
	var used []string
	for _, d := range fileDirectives {
		if !want[d] || len(have[d]) == 0 {
			continue
		}
		p, err := pick(d, have[d], refs[d])
		if err != nil {
			return "", nil, err
		}
		blocks[d] = p.body
		if !contains(used, p.file) {
			used = append(used, p.file)
		}
	}
	if len(blocks) == 0 {
		return profile, nil, nil
	}

	var b strings.Builder
	for _, l := range lines {
		if _, ok := blocks[l.block]; ok {
			continue
		}
		if _, ok := blocks[l.key]; ok {
			if l.key == "tls-auth" && len(l.args) > 1 { // keep the key direction
				b.WriteString("tls-auth [inline] " + l.args[1] + "\n")
			}
			continue
		}
		b.WriteString(l.text + "\n")
	}
	out := strings.TrimRight(b.String(), "\n") + "\n"
	for _, d := range fileDirectives {
		if body, ok := blocks[d]; ok {
			out += "<" + d + ">\n" + strings.TrimRight(body, "\n") + "\n</" + d + ">\n"
		}
	}
	if blocks["cert"] != "" || blocks["key"] != "" {
		if err := checkKeyPair(out); err != nil {
			return "", nil, err
		}
	}
	return out, used, nil
}

// pick chooses the file for a directive: the one the profile names, else the
// only one that fits.
func pick(directive string, parts []filePart, ref string) (filePart, error) {
	for _, p := range parts {
		if ref != "" && strings.EqualFold(p.file, ref) {
			return p, nil
		}
	}
	for _, p := range parts[1:] {
		if p.body != parts[0].body {
			return filePart{}, fmt.Errorf("two files fit %s: %s and %s – choose only one", directive, parts[0].file, p.file)
		}
	}
	return parts[0], nil
}

// checkKeyPair makes sure an inline client certificate and key belong together.
func checkKeyPair(profile string) error {
	var cert, key string
	for _, l := range splitProfile(profile) {
		_, body, _ := strings.Cut(l.text, "\n")
		switch l.block {
		case "cert":
			cert = body
		case "key":
			key = body
		}
	}
	if cert == "" || key == "" {
		return nil // Parse or MissingFiles names what is missing
	}
	if _, err := tls.X509KeyPair([]byte(cert), []byte(key)); err != nil {
		if strings.Contains(err.Error(), "does not match") {
			return errors.New("client certificate and private key do not belong together")
		}
		return fmt.Errorf("client certificate: %w", err)
	}
	return nil
}
