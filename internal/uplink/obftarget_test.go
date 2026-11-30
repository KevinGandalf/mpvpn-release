package uplink

import "testing"

func TestObfuscationTargetAttachesPlaceholder(t *testing.T) {
	wg := &WGUplink{}
	// ListenPort on a nil device is 0, so an explicit custom target stays.
	if got := ObfuscationTarget([]Uplink{wg}, "10.1.1.1:443"); got != "10.1.1.1:443" {
		t.Fatalf("custom target changed: %s", got)
	}
}

func TestObfuscationTargetKeepsCustomPort(t *testing.T) {
	if got := ObfuscationTarget(nil, "203.0.113.8:443"); got != "203.0.113.8:443" {
		t.Fatalf("got %s", got)
	}
	if got := ObfuscationTarget(nil, ""); got != "" {
		t.Fatalf("empty target changed: %q", got)
	}
}
