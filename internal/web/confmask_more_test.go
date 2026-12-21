package web

import (
	"strings"
	"testing"
)

func TestMaskTransportAndMoreSecrets(t *testing.T) {
	stored := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.8.1.2/32\nJc = 3\nHeaderProtectionKey = SGVhZGVyUHJvdGVjdGlvbktleTMyQnl0ZXNMb25nISE=\n" +
		"[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nPresharedKey = cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHM=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n" +
		"[Transport]\nShadowsocks = ss://chacha20-ietf-poly1305:s3cr3t-pw@203.0.113.7:8388\nSOCKS5 = socks5://alice:pr0xy-pw@198.51.100.2:1080\n" +
		"[Obfuscation]\nURL = wss://relay.example/tunnel\nToken = obfs-t0ken\n"
	m := maskConf(stored)
	for _, secret := range []string{"s3cr3t-pw", "pr0xy-pw", "obfs-t0ken", "cHNrcHNr", "SGVhZGVy", "AAAAAAAA"} {
		if strings.Contains(m, secret) {
			t.Fatalf("secret %q visible:\n%s", secret, m)
		}
	}
	for _, visible := range []string{"chacha20-ietf-poly1305:", "@203.0.113.7:8388", "socks5://alice:", "@198.51.100.2:1080", "wss://relay.example/tunnel", "Jc = 3"} {
		if !strings.Contains(m, visible) {
			t.Fatalf("%q hidden:\n%s", visible, m)
		}
	}
	if got := unmaskConf(m, stored); got != stored {
		t.Fatalf("round trip:\n%s", got)
	}
	// the user changes the proxy host and keeps the masked password
	ed := strings.Replace(m, "198.51.100.2", "198.51.100.9", 1)
	if got := unmaskConf(ed, stored); !strings.Contains(got, "socks5://alice:pr0xy-pw@198.51.100.9:1080") {
		t.Fatalf("host change lost the password:\n%s", got)
	}
	// SIP002: the whole user info is the secret
	sip := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAllowedIPs = 0.0.0.0/0\n[Transport]\nShadowsocks = ss://YWVzLTI1Ni1nY206cHc@203.0.113.7:8388\n"
	if mm := maskConf(sip); strings.Contains(mm, "YWVzLTI1Ni1nY206cHc") || unmaskConf(mm, sip) != sip {
		t.Fatalf("SIP002:\n%s", mm)
	}
}

func TestMaskClientConf(t *testing.T) {
	stored := "[Client]\nPreset = surfshark\nLocation = de-fra\nUsername = svc\nPassword = p#s w\n"
	m := maskConf(stored)
	if strings.Contains(m, "p#s w") || !strings.Contains(m, "Username = svc") || !strings.Contains(m, "Password = "+keyMask) {
		t.Fatalf("masked: %q", m)
	}
	edited := strings.Replace(m, "de-fra", "nl-ams", 1)
	if got := unmaskConf(edited, stored); got != strings.Replace(stored, "de-fra", "nl-ams", 1) {
		t.Fatalf("unmasked: %q", got)
	}
	nord := "[Client]\nPreset = nordvpn\nToken = abcdef123456\n"
	if strings.Contains(maskConf(nord), "abcdef123456") || unmaskConf(maskConf(nord), nord) != nord {
		t.Fatal("nordvpn token")
	}
}
