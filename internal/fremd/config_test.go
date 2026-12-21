package fremd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	ok := []string{
		"[Client]\nPreset = adguard\nLocation = de\n",
		"[Client]\nPreset = adguard\nProtocol = quic\n",
		"[Client]\nPreset = nordvpn\nToken = e9f2abcd1234ffff\nProtocol = nordwhisper\nLocation = Germany\n",
		"[Client]\nPreset = custom\nStart = /opt/lw/lightway-client --config-file '/etc/lw/a b.yaml'\nMode = tun\nDNS = 10.0.0.1\n",
		"[Client]\nPreset = custom\nStart = /opt/x/client\nMode = socks\nSocks = 127.0.0.1:9050\nUDP = off\n",
	}
	for _, c := range ok {
		if !IsClient(c) {
			t.Fatalf("IsClient(%q) = false", c)
		}
		if _, err := Parse(c); err != nil {
			t.Fatalf("Parse(%q): %v", c, err)
		}
	}
	bad := map[string]string{
		"[Client]\nLocation = de\n":                                                     "Preset is missing",
		"[Client]\nPreset = expressvpn\n":                                               "unknown Preset",
		"[Client]\nPreset = adguard\nToken = abcdefgh12\n":                              "no Token",
		"[Client]\nPreset = adguard\nProtocol = nordwhisper\n":                          "AdGuard Protocol",
		"[Client]\nPreset = nordvpn\nProtocol = quic\n":                                 "NordVPN Protocol",
		"[Client]\nPreset = custom\nMode = tun\n":                                       "needs Start",
		"[Client]\nPreset = custom\nStart = client\nMode = tun\n":                       "absolute path",
		"[Client]\nPreset = custom\nStart = /x\n":                                       "Mode = tun or socks",
		"[Client]\nPreset = adguard\nStart = /x\n":                                      "only for Preset = custom",
		"[Client]\nPreset = adguard\nLocation = de; rm -rf /\n":                         "Location",
		"[Client]\nPreset = adguard\nBinary = bin/adguardvpn-cli\n":                     "absolute path",
		"[Client]\nPreset = custom\nStart = /x\nMode = socks\nSocks = localhost:1\n":    "IPv4:port",
		"[Client]\nPreset = adguard\nFoo = 1\n":                                         "unknown key",
		"[SOCKS5]\nServer = 1.2.3.4:1080\n":                                             "unknown section",
		"[Client]\nPreset = custom\nStart = /x 'open\nMode = tun\n":                     "unclosed quote",
		"[Client]\nPreset = surfshark\nUsername = a\nPassword = b\n":                    "needs Location",
		"[Client]\nPreset = surfshark\nLocation = de-fra\n":                             "Username and Password",
		"[Client]\nPreset = surfshark\nLocation = de fra\nUsername = a\nPassword = b\n": "server name",
		"[Client]\nPreset = adguard\nUsername = a\n":                                    "only for Preset = surfshark",
	}
	for c, want := range bad {
		_, err := Parse(c)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%q) = %v, want error with %q", c, err, want)
		}
	}
}

func TestSplitArgs(t *testing.T) {
	got, err := splitArgs(`/bin/x -a  "b c" 'd e' f`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/bin/x", "-a", "b c", "d e", "f"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
}

func TestPlans(t *testing.T) {
	c, _ := Parse("[Client]\nPreset = adguard\nLocation = Frankfurt\nProtocol = quic\n")
	p := PlanFor("ag", c)
	if p.Mode != "socks" || p.Socks != "127.0.0.1:1080" {
		t.Fatalf("adguard plan: %+v", p)
	}
	d := strings.Join(p.Daemon, " ")
	if !strings.HasSuffix(d, "adguardvpn-cli connect --no-fork --boot -y -4 -l Frankfurt") {
		t.Fatalf("adguard daemon: %s", d)
	}
	if last := p.Setup[len(p.Setup)-1].Args; strings.Join(last[1:], " ") != "config set-protocol quic" {
		t.Fatalf("adguard setup: %v", last)
	}

	c, _ = Parse("[Client]\nPreset = nordvpn\nToken = secrettoken123\nProtocol = nordwhisper\nLocation = de\n")
	p = PlanFor("nord", c)
	if p.Mode != "tun" || p.DNS != "103.86.96.100" || p.ReadyMatch == "" || p.Secret != "secrettoken123" {
		t.Fatalf("nordvpn plan: %+v", p)
	}
	var steps []string
	for _, s := range p.Up {
		steps = append(steps, strings.Join(s.Args[1:], " "))
	}
	all := strings.Join(steps, "; ")
	for _, want := range []string{"login --token secrettoken123", "set pq off; set protocol nordwhisper", "set killswitch off", "connect de"} {
		if !strings.Contains(all, want) {
			t.Fatalf("nordvpn steps %q lack %q", all, want)
		}
	}
	// the consent question (set analytics off) before the login
	if !strings.HasPrefix(all, "set analytics off; login") || !strings.HasSuffix(all, "connect de") {
		t.Fatalf("nordvpn order: %s", all)
	}
	if redact("token secrettoken123 x", p.Secret) != "token ••• x" {
		t.Fatal("secret not redacted")
	}
}

func TestSurfsharkPlan(t *testing.T) {
	dir := t.TempDir()
	oldData := DataDir
	DataDir = dir
	defer func() { DataDir = oldData }()
	c, err := Parse("[Client]\nPreset = surfshark\nLocation = DE-FRA\nUsername = svcuser\nPassword = s3cr\"et\n")
	if err != nil {
		t.Fatal(err)
	}
	p := PlanFor("ss", c)
	if p.Mode != "tun" || p.DNS != surfsharkDNS || p.Secret != `s3cr"et` || p.Prepare == nil || !p.Glibc {
		t.Fatalf("surfshark plan: %+v", p)
	}
	if err := p.Prepare("mpfc3n"); err != nil {
		t.Fatal(err)
	}
	var opts map[string]any
	b, _ := os.ReadFile(filepath.Join(dir, "uplink-ss", "options.json"))
	if err := json.Unmarshal(b, &opts); err != nil {
		t.Fatal(err)
	}
	if opts["server_hostname"] != "de-fra.prod.surfshark.com" || opts["gateway_interface"] != "mpfc3n" || opts["server_port"] != float64(17000) || opts["firewall"] != false {
		t.Fatalf("options: %v", opts)
	}
	var auth map[string]string
	b, _ = os.ReadFile(filepath.Join(dir, "uplink-ss", "auth.json"))
	if err := json.Unmarshal(b, &auth); err != nil || auth["username"] != "svcuser" || auth["password"] != `s3cr"et` {
		t.Fatalf("auth: %s %v", b, err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "uplink-ss", "auth.json")); st.Mode().Perm() != 0o600 {
		t.Fatalf("auth.json mode %v", st.Mode())
	}
	if st, err := os.Stat(filepath.Join(dir, "uplink-ss", "bin", "resolvectl")); err != nil || st.Mode()&0o111 == 0 {
		t.Fatalf("resolvectl stub: %v", err)
	}
	if !strings.Contains(strings.Join(p.Env, " "), "PATH="+filepath.Join(dir, "uplink-ss", "bin")+":") {
		t.Fatalf("env: %v", p.Env)
	}
}

func TestSurfsharkRoot(t *testing.T) {
	blk, _ := pem.Decode(surfsharkRoot)
	if blk == nil || blk.Type != "CERTIFICATE" {
		t.Fatal("no certificate")
	}
	sum := sha256.Sum256(blk.Bytes)
	// fingerprint from github.com/surfshark/dausos README
	if got := strings.ToUpper(hex.EncodeToString(sum[:])); got != "34CF5B8B771034268AC3A6592E4B0B496F174155CFD2D5F30ABC7C7F0B8F93E9" {
		t.Fatalf("root fingerprint %s", got)
	}
}

func TestShimSource(t *testing.T) {
	b, err := os.ReadFile("../../contrib/fremd/glibcshim.c")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != glibcShimSource {
		t.Fatal("glibcShimSource differs from contrib/fremd/glibcshim.c")
	}
}
