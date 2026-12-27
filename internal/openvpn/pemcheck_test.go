package openvpn

import (
	"crypto/x509"
	"os"
	"strings"
	"testing"
	"time"
)

func inlineProfile(k testPKI) string {
	return "client\nremote a.example 1194\n<ca>\n" + string(k.ca) + "</ca>\n<cert>\n" + string(k.cert) + "</cert>\n<key>\n" + string(k.key) + "</key>\n"
}

func TestCheckCertsRepairs(t *testing.T) {
	k := newPKI(t)
	good := inlineProfile(k)
	if out, w, err := CheckCerts(good); err != nil || out != good || len(w) != 0 {
		t.Fatalf("clean profile changed: %v %v\n%s", err, w, out)
	}
	cert := string(k.cert)
	for name, bad := range map[string]string{
		"indented":     "  " + strings.ReplaceAll(strings.TrimSpace(cert), "\n", "\n  ") + "\n",
		"one line":     strings.ReplaceAll(strings.TrimSpace(cert), "\n", " ") + "\n",
		"escaped":      strings.ReplaceAll(strings.TrimSpace(cert), "\n", `\n`) + "\n",
		"smart dashes": strings.ReplaceAll(cert, "-----", "\u2014\u2014-"),
		"attributes":   "Bag Attributes\n    friendlyName: client\n" + cert,
	} {
		out, _, err := CheckCerts(strings.Replace(good, cert, bad, 1))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if c, err := Parse(out); err != nil || string(c.Cert) != cert {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}

func TestCheckCertsErrors(t *testing.T) {
	k, other := newPKI(t), newPKI(t)
	good, cert, key := inlineProfile(k), string(k.cert), string(k.key)
	lines := strings.SplitAfter(cert, "\n")
	for want, prof := range map[string]string{
		"<cert>: line 1: BEGIN CERTIFICATE has no matching END": strings.Replace(good, cert, strings.Join(lines[:len(lines)-2], ""), 1),
		"<cert>: line 3: invalid character":                     strings.Replace(good, cert, lines[0]+lines[1]+"*"+strings.Join(lines[2:], ""), 1),
		"<cert>: line 1: damaged BEGIN/END line":                strings.Replace(good, cert, strings.Replace(cert, "-----BEGIN CERTIFICATE-----", "-----BEGIN CERTIFICATE", 1), 1),
		"<cert>: line 1: END CERTIFICATE without":               strings.Replace(good, cert, lines[len(lines)-2], 1),
		"block starting at line 1 is incomplete":                strings.Replace(good, cert, lines[0]+lines[1][1:]+strings.Join(lines[2:], ""), 1),
		"<cert>: the certificate is damaged":                    strings.Replace(good, cert, lines[0]+strings.Join(lines[2:], ""), 1),
		"<key>: contains no private key":                        strings.Replace(good, key, cert, 1),
		"<ca>: contains no certificate":                         strings.Replace(good, string(k.ca), key, 1),
		"<key>: the block is empty":                             strings.Replace(good, key, "", 1),
		"do not belong together":                                strings.Replace(good, key, string(other.key), 1),
	} {
		if _, _, err := CheckCerts(prof); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	// a file: the message names it
	if _, _, err := WithFiles(cgProfile, []File{{"client.crt", []byte(strings.Join(lines[:3], ""))}}, false); err == nil || !strings.HasPrefix(err.Error(), "client.crt: line 1:") {
		t.Errorf("file: %v", err)
	}
}

func TestCheckCertsStaticKeys(t *testing.T) {
	static, _ := os.ReadFile("testdata/static-key.txt")
	v2, _ := os.ReadFile("testdata/tls-crypt-v2-client.txt")
	for d, body := range map[string]string{"tls-auth": string(static), "tls-crypt": string(static), "tls-crypt-v2": string(v2)} {
		if _, _, err := CheckCerts("client\nremote a\n<" + d + ">\n" + body + "\n</" + d + ">\n"); err != nil {
			t.Errorf("%s: %v", d, err)
		}
	}
	short := strings.SplitAfter(string(static), "\n")
	cut := strings.Join(append(append([]string{}, short[:len(short)-4]...), "-----END OpenVPN Static key V1-----\n"), "")
	if _, _, err := CheckCerts("client\nremote a\n<tls-auth>\n" + cut + "</tls-auth>\n"); err == nil {
		t.Error("cut static key accepted")
	}
}

func TestCertDates(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	c := &x509.Certificate{NotBefore: now.AddDate(-2, 0, 0), NotAfter: now.AddDate(-1, 0, 0)}
	if w := certDates("<ca>", c, now); len(w) != 1 || w[0] != "<ca>: the certificate expired on 2025-12-27" {
		t.Fatalf("%v", w)
	}
	c.NotAfter = now.AddDate(1, 0, 0)
	if w := certDates("<ca>", c, now); w != nil {
		t.Fatalf("%v", w)
	}
}
