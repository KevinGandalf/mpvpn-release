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
