package wgquick

import (
	"strings"
	"testing"
)

// Synthetic keys (32 zero/one bytes), shaped like real provider files.
const (
	k0 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	k1 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
)

func TestParseProviderStyles(t *testing.T) {
	cases := []struct {
		name, conf, ip string
		want           []string
		notWant        []string
	}{
		{
			name:    "mullvad (dual-stack address, ::/0)",
			conf:    "[Interface]\n# Device: Grand Pup\nPrivateKey = " + k0 + "\nAddress = 10.73.237.193/32,fc00:bbbb:bbbb:bb01::a:edc0/128\nDNS = 10.64.0.1\n\n[Peer]\nPublicKey = " + k1 + "\nAllowedIPs = 0.0.0.0/0,::0/0\nEndpoint = 185.209.196.73:51820\n",
			ip:      "10.73.237.193",
			want:    []string{"private_key=" + k0, "public_key=" + k1, "endpoint=185.209.196.73:51820", "allowed_ip=0.0.0.0/0"},
			notWant: []string{"::", "10.64.0.1", "DNS"},
		},
		{
			name: "ivpn (preshared key, port 443)",
			conf: "[Interface]\nPrivateKey = " + k0 + "\nAddress = 172.18.51.58/32\nDNS = 172.16.0.1\n\n[Peer]\nPublicKey = " + k1 + "\nPresharedKey = " + k0 + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 37.58.60.151:443",
			ip:   "172.18.51.58",
			want: []string{"preshared_key=" + k0, "endpoint=37.58.60.151:443"},
		},
		{
			name: "surfshark (hostname endpoint, Address before key, comments, /16)",
			conf: "#\n# Use this configuration with WireGuard client\n#\n[Interface]\nAddress = 10.14.0.2/16\nPrivateKey = " + k0 + "\nDNS = 162.252.172.57, 149.154.159.92\n[Peer]\nPublicKey = " + k1 + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = de-ber.prod.surfshark.com:51820\nPersistentKeepalive = 25\n",
			ip:   "10.14.0.2",
			want: []string{"endpoint=de-ber.prod.surfshark.com:51820", "persistent_keepalive_interval=25"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !Is(c.conf) {
				t.Fatal("not detected as wg-quick")
			}
			f, err := Parse(c.conf)
			if err != nil {
				t.Fatal(err)
			}
			if f.LocalIP.String() != c.ip {
				t.Errorf("local ip = %s, want %s", f.LocalIP, c.ip)
			}
			if !strings.HasPrefix(f.UAPI, "private_key=") {
				t.Errorf("private_key must come first (UAPI device section):\n%s", f.UAPI)
			}
			for _, w := range c.want {
				if !strings.Contains(f.UAPI, w) {
					t.Errorf("missing %q in\n%s", w, f.UAPI)
				}
			}
			for _, nw := range c.notWant {
				if strings.Contains(f.UAPI, nw) {
					t.Errorf("must not contain %q:\n%s", nw, f.UAPI)
				}
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	bad := map[string]string{
		"ipv6-only peer": "[Interface]\nPrivateKey = " + k0 + "\n[Peer]\nPublicKey = " + k1 + "\nAllowedIPs = ::/0\n",
		"no private key": "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + k1 + "\nAllowedIPs = 0.0.0.0/0\n",
		"no peer":        "[Interface]\nPrivateKey = " + k0 + "\n",
		"garbage line":   "[Interface]\nPrivateKey = " + k0 + "\nfoo\n[Peer]\nPublicKey = " + k1 + "\nAllowedIPs = 0.0.0.0/0\n",
	}
	for name, conf := range bad {
		if _, err := Parse(conf); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestUAPIIsNotWGQuick(t *testing.T) {
	if Is("private_key=" + k0 + "\npublic_key=" + k1 + "\nendpoint=1.2.3.4:51820\nallowed_ip=0.0.0.0/0") {
		t.Fatal("UAPI text detected as wg-quick")
	}
	if _, ok := LocalIP("private_key=x"); ok {
		t.Fatal("LocalIP from UAPI text")
	}
}

func TestMultiplePeers(t *testing.T) {
	conf := "[Interface]\nPrivateKey = " + k0 + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + k1 + "\nAllowedIPs = 10.1.0.0/16\n[Peer]\nPublicKey = " + k0 + "\nAllowedIPs = 10.2.0.0/16, fd00::/8\n"
	f, err := Parse(conf)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(f.UAPI, "public_key=") != 2 || !strings.Contains(f.UAPI, "allowed_ip=10.2.0.0/16") || strings.Contains(f.UAPI, "fd00") {
		t.Fatalf("multi-peer conversion wrong:\n%s", f.UAPI)
	}
}

func TestParseDNS(t *testing.T) {
	f, err := Parse("[Interface]\nPrivateKey = x\nAddress = 10.64.0.2/32\nDNS = 10.64.0.1, fc00:bbbb::1, corp.example\n[Peer]\nPublicKey = y\nAllowedIPs = 0.0.0.0/0\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.DNS) != 1 || f.DNS[0].String() != "10.64.0.1" {
		t.Fatalf("DNS = %v", f.DNS)
	}
}

// MPVPN extension sections are skipped by the parser.
func TestExtensionSectionsIgnored(t *testing.T) {
	conf := "[Interface]\nPrivateKey = cHJpdg==\nAddress = 10.64.0.2/32\n\n[Peer]\nPublicKey = cHVi\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n\n" +
		"[Rotation]\nPeer = AAAA, 5.6.7.8:51820\nCurrent = 0\n\n[Obfuscation]\nURL = wss://relay.example/t\n"
	if _, err := Parse(conf); err != nil {
		t.Fatal(err)
	}
}

func TestParseAmneziaWG(t *testing.T) {
	conf := "[Interface]\nPrivateKey = " + k0 + "\nAddress = 10.8.1.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 18\n" +
		"H1 = 1020325451\nH2 = 3288052141\nH3 = 1766607858\nH4 = 2164071854-2164071900\nI1 = <b 0xc2000000011122334455>\n" +
		"[Peer]\nPublicKey = " + k1 + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n[Transport]\nOrder = udp\n"
	if !IsAmneziaWG(conf) {
		t.Fatal("not detected as AmneziaWG")
	}
	f, err := Parse(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !f.AmneziaWG {
		t.Fatal("File.AmneziaWG not set")
	}
	for _, want := range []string{"jc=4", "jmin=40", "jmax=70", "s1=15", "s2=18", "h1=1020325451", "h4=2164071854-2164071900", "i1=<b 0xc2000000011122334455>"} {
		if !strings.Contains(f.UAPI, want+"\n") {
			t.Errorf("UAPI lacks %q:\n%s", want, f.UAPI)
		}
	}
	// device keys before the first peer
	if strings.Index(f.UAPI, "jc=") > strings.Index(f.UAPI, "public_key=") {
		t.Fatalf("jc after public_key:\n%s", f.UAPI)
	}
	plain := "[Interface]\nPrivateKey = " + k0 + "\n[Peer]\nPublicKey = " + k1 + "\nAllowedIPs = 0.0.0.0/0\n# Jc = 4 in a comment\n"
	if IsAmneziaWG(plain) {
		t.Fatal("plain WireGuard detected as AmneziaWG")
	}
	if f, err := Parse(plain); err != nil || f.AmneziaWG {
		t.Fatalf("plain: %v %v", f, err)
	}
}

// A provider file copied from iOS Notes, mail or chat apps: lines separated by
// U+2028 or \r, non-breaking spaces, a BOM, zero-width characters.
func TestPastedFromPhone(t *testing.T) {
	lines := []string{
		"[Interface]",
		"Address = 10.72.53.87/32,fc00:bbbb:bbbb:bb01::9:3556/128",
		"PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DNS = 193.138.219.228",
		"MTU = 1380",
		"",
		"[Peer]",
		"AllowedIPs = 0.0.0.0/0, ::/0",
		"Endpoint = 185.213.155.74:3054",
		"PersistentKeepalive = 25",
		"PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
	}
	for name, conf := range map[string]string{
		"lf":       strings.Join(lines, "\n"),
		"crlf":     strings.Join(lines, "\r\n"),
		"cr":       strings.Join(lines, "\r"),
		"u2028":    strings.Join(lines, "\u2028"),
		"u2029":    strings.Join(lines, "\u2029"),
		"nbsp+bom": string(rune(0xFEFF)) + strings.ReplaceAll(strings.Join(lines, "\n"), " = ", "\u00a0=\u00a0"),
		"zwsp":     strings.Join(lines, "\u200b\n"),
	} {
		if !Is(conf) {
			t.Errorf("%s: not recognised as wg-quick", name)
			continue
		}
		f, err := Parse(conf)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if f.LocalIP.String() != "10.72.53.87" {
			t.Errorf("%s: local ip %s", name, f.LocalIP)
		}
		if ip, ok := LocalIP(conf); !ok || ip.String() != "10.72.53.87" {
			t.Errorf("%s: LocalIP %v %v", name, ip, ok)
		}
	}
	if s := "[Interface]\nPrivateKey = x\n"; Normalize(s) != s {
		t.Error("clean text changed")
	}
}
