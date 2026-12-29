package wfp

import (
	"os"
	"testing"
)

// TestWindows goes through a life of the rules. It cuts the PC off for a
// moment and needs administrator rights: MPVPN_WFP_TEST=1.
func TestWindows(t *testing.T) {
	if os.Getenv("MPVPN_WFP_TEST") == "" {
		t.Skip("only by hand")
	}
	const luid = 0x35000001000000
	step := func(name string, err error, want bool) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if on, err := Locked(); err != nil || on != want {
			t.Fatalf("%s: locked %v (%v), want %v", name, on, err, want)
		}
	}
	t.Cleanup(func() { Release() })
	step("nothing there", Release(), false)
	step("DNS guard", Apply(Mode{DNS: true}, luid), false)
	step("kill switch", Apply(Mode{Kill: true, LAN: true, DNS: true}, luid), true)
	step("without LAN", Apply(Mode{Kill: true}, luid+1), true)
	step("back to the DNS guard", Apply(Mode{DNS: true}, luid), false)
	step("kill switch again", Apply(Mode{Kill: true, LAN: true}, luid), true)
	step("lock without tunnels", Apply(Mode{Kill: true, LAN: true}, 0), true)
	step("release", Release(), false)
	step("release twice", Release(), false)
}
