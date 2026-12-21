package fremd

import (
	"strings"
	"testing"
)

func TestSqueezeRepeats(t *testing.T) {
	loop := strings.Repeat("Your choice: [y/n]Invalid response. Please answer with yes/no.\n", 50)
	got := redact("Do you allow us?\n"+loop+"Your choice: [y/n]", "")
	want := "Do you allow us?\nYour choice: [y/n]Invalid response. Please answer with yes/no. (×50)\nYour choice: [y/n]"
	if got != want {
		t.Fatalf("got %q", got)
	}
	if got := squeezeRepeats("a\na\nb"); got != "a\na\nb" {
		t.Fatalf("two lines folded: %q", got)
	}
}

func TestNordConsentBeforeLogin(t *testing.T) {
	p := PlanFor("n", &Config{Preset: "nordvpn", Token: "tok", Protocol: "nordwhisper"})
	if len(p.Up) < 2 || p.Up[0].Args[1] != "set" || p.Up[0].Args[2] != "analytics" || p.Up[0].Stdin == "" {
		t.Fatalf("first step must answer the consent question: %+v", p.Up[0])
	}
	if p.Up[1].Args[1] != "login" {
		t.Fatalf("second step must be the login: %+v", p.Up[1])
	}
}

func TestPeerMAC(t *testing.T) {
	a, b := PeerMAC("adguard-test"), PeerMAC("adguard-test")
	if a != b || a == PeerMAC("nordlynx") || !strings.HasPrefix(a, "02:") || len(a) != 17 {
		t.Fatalf("PeerMAC: %s %s", a, PeerMAC("nordlynx"))
	}
}

func TestNordKX(t *testing.T) {
	kx, pq := nordKX("Status: Connected\nProtocol: NordLynx\nPost-quantum VPN: Enabled\n")
	if !pq || !strings.HasPrefix(kx, "NordLynx") {
		t.Fatalf("nordlynx: %q %v", kx, pq)
	}
	if kx, pq := nordKX("Status: Connected\nProtocol: NordWhisper\nPost-quantum VPN: Disabled\n"); pq || kx != "NordWhisper" {
		t.Fatalf("nordwhisper: %q %v", kx, pq)
	}
	p := PlanFor("n", &Config{Preset: "nordvpn", Protocol: "nordlynx"})
	last := p.Up[len(p.Up)-2]
	if strings.Join(last.Args[1:], " ") != "set pq on" {
		t.Fatalf("nordlynx: pq on missing before connect: %v", last.Args)
	}
	if p := PlanFor("s", &Config{Preset: "surfshark", Location: "de-fra"}); !p.FixedPQ {
		t.Fatal("dausos not marked post-quantum")
	}
}
