package web

import (
	"strings"
	"testing"
)

func TestMaskOpenVPNSecrets(t *testing.T) {
	stored := "client\nremote a 1194\n<ca>\nCA-PEM\n</ca>\n<cert>\nCERT\n</cert>\n<key>\nPRIVATE-KEY-PEM\n</key>\n<tls-crypt>\nSTATIC-KEY\n</tls-crypt>\n<auth-user-pass>\nalice\ns3cret\n</auth-user-pass>\n"
	m := maskConf(stored)
	for _, secret := range []string{"PRIVATE-KEY-PEM", "STATIC-KEY", "s3cret"} {
		if strings.Contains(m, secret) {
			t.Fatalf("%s visible:\n%s", secret, m)
		}
	}
	if !strings.Contains(m, "CA-PEM") || !strings.Contains(m, "CERT") || !strings.Contains(m, "alice") {
		t.Fatalf("public parts hidden:\n%s", m)
	}
	edited := strings.Replace(m, "remote a 1194", "remote b 443", 1)
	if got := unmaskConf(edited, stored); got != strings.Replace(stored, "remote a 1194", "remote b 443", 1) {
		t.Fatalf("unmask:\n%s", got)
	}
	// a new key typed in replaces the stored one
	edited = strings.Replace(m, "<key>\n"+keyMask, "<key>\nNEW-KEY", 1)
	if got := unmaskConf(edited, stored); !strings.Contains(got, "NEW-KEY") || strings.Contains(got, "PRIVATE-KEY-PEM") || !strings.Contains(got, "STATIC-KEY") {
		t.Fatalf("new key:\n%s", got)
	}
}
