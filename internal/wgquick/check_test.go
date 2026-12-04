package wgquick

import (
	"strings"
	"testing"
)

const goodConf = "[Interface]\nAddress = 10.72.53.87/32,fc00:bbbb:bbbb:bb01::9:3556/128\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nDNS = 193.138.219.228\nMTU = 1380\n\n[Peer]\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 185.213.155.74:3054\nPersistentKeepalive = 25\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n"

func levels(r Report, level string) []string {
	var out []string
	for _, i := range r.Issues {
		if i.Level == level {
			out = append(out, i.DE)
		}
	}
	return out
}

func TestCheckGood(t *testing.T) {
	r := Check(goodConf)
	if !r.OK || r.LocalIP != "10.72.53.87" || r.Endpoint != "185.213.155.74:3054" || r.Peers != 1 || r.Changed {
		t.Fatalf("%+v", r)
	}
	if len(levels(r, LevelInfo)) == 0 { // MTU, IPv6 parts
		t.Fatal("no info about ignored settings")
	}
}

func TestCheckRepairs(t *testing.T) {
	// iPad notes: U+2028 line breaks, Address and PrivateKey value wrapped onto the next line
	in := strings.ReplaceAll(goodConf, "Address = ", "Address =\n")
	in = strings.ReplaceAll(in, "PrivateKey = ", "PrivateKey =\n")
	in = strings.ReplaceAll(in, "\n", " ")
	r := Check(in)
	if !r.OK || r.LocalIP != "10.72.53.87" || !r.Changed {
		t.Fatalf("%+v", r)
	}
	if n := len(levels(r, LevelFixed)); n != 3 { // separators + 2 joined lines
		t.Fatalf("fixed: %v", levels(r, LevelFixed))
	}
	if _, err := Parse(r.Clean); err != nil {
		t.Fatal(err)
	}
	if Repair(in) != r.Clean {
		t.Fatal("Repair differs")
	}
}

func TestCheckErrors(t *testing.T) {
	for name, c := range map[string]struct{ conf, want string }{
		"empty":        {"", "leer"},
		"no sections":  {"Address = 10.0.0.1/32\n", "keine WireGuard-Konfiguration"},
		"empty pk":     {strings.Replace(goodConf, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "", 1), "PrivateKey fehlt"},
		"short pk":     {strings.Replace(goodConf, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "AAAAAAAA", 1), "kein gültiger"},
		"empty pub":    {strings.Replace(goodConf, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "", 1), "PublicKey des Servers fehlt"},
		"no address":   {strings.Replace(goodConf, "Address = 10.72.53.87/32,fc00:bbbb:bbbb:bb01::9:3556/128\n", "", 1), "Address fehlt"},
		"v6 address":   {strings.Replace(goodConf, "10.72.53.87/32,", "", 1), "keine IPv4-Adresse"},
		"no endpoint":  {strings.Replace(goodConf, "Endpoint = 185.213.155.74:3054\n", "", 1), "Endpoint (Server-Adresse:Port) fehlt"},
		"bad endpoint": {strings.Replace(goodConf, "185.213.155.74:3054", "185.213.155.74", 1), "nicht Adresse:Port"},
		"no peer":      {goodConf[:strings.Index(goodConf, "[Peer]")], "[Peer] fehlt"},
		"wrong sect":   {strings.Replace(goodConf, "MTU = 1380", "Endpoint = 1.2.3.4:5", 1), "gehört in [Peer]"},
		"garbage line": {strings.Replace(goodConf, "MTU = 1380", "hallo welt", 1), "Zeile"},
	} {
		r := Check(c.conf)
		if r.OK {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(strings.Join(levels(r, LevelError), " | "), c.want) {
			t.Errorf("%s: %v", name, levels(r, LevelError))
		}
		for _, i := range r.Issues {
			if i.Level == LevelError && (i.EN == "" || i.DE == "") {
				t.Errorf("%s: untranslated %+v", name, i)
			}
		}
	}
}

func TestCheckUAPI(t *testing.T) {
	r := Check("private_key=abc\npublic_key=def\n")
	if r.Kind != "uapi" || !r.OK {
		t.Fatalf("%+v", r)
	}
}
