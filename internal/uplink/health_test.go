package uplink

import (
	"testing"
	"time"
)

func TestNextProbeRetriesFastWhileFailing(t *testing.T) {
	if got := nextProbe(true, 5*time.Second); got != 5*time.Second {
		t.Errorf("healthy: %v", got)
	}
	if got := nextProbe(false, 5*time.Second); got != failRetry {
		t.Errorf("failing: %v, want %v", got, failRetry)
	}
	if got := nextProbe(false, 500*time.Millisecond); got != 500*time.Millisecond {
		t.Errorf("short interval must not be stretched: %v", got)
	}
}

func TestKickNeverBlocks(t *testing.T) {
	u := &WGUplink{}
	u.init("t", 1)
	for i := 0; i < 5; i++ {
		u.Kick()
	}
	if len(u.kick) != 1 {
		t.Fatal("kicks must coalesce")
	}
	(&WGUplink{}).Kick() // no channel (tests, zero value): no panic, no block
}

func TestKickMarksSuspect(t *testing.T) {
	u := &WGUplink{}
	u.init("t", 1)
	if u.Suspect() {
		t.Fatal("fresh uplink suspect")
	}
	u.Kick()
	if !u.Suspect() {
		t.Fatal("kick must mark suspect until the next good probe")
	}
}

// A MPVPN box refuses HTTPS to DoH resolvers: behind one, the default probe
// target would make a working uplink look dead.
func TestProbeBehindBox(t *testing.T) {
	box := &WGUplink{box: true}
	if p := probeFor(box, defaultProbe); p != "1.1.1.1:80" {
		t.Fatal(p)
	}
	if p := probeFor(box, "192.0.2.1:443"); p != "192.0.2.1:443" {
		t.Fatal("own target changed:", p)
	}
	if p := probeFor(&WGUplink{}, defaultProbe); p != defaultProbe {
		t.Fatal(p)
	}
}
