package stack

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

// fakeIP records the ip commands and answers `link show` with a canned MAC.
type fakeIP struct {
	mac    string
	down   bool // link administratively down (boot, before networking)
	routes string
	calls  [][]string
}

func (f *fakeIP) run(args ...string) (string, error) {
	f.calls = append(f.calls, args)
	if len(args) >= 2 && args[0] == "link" && args[1] == "show" {
		flags := "<BROADCAST,MULTICAST,UP,LOWER_UP>"
		if f.down {
			flags = "<BROADCAST,MULTICAST>"
		}
		return fmt.Sprintf("2: eth0: %s mtu 1500\n    link/ether %s brd ff:ff:ff:ff:ff:ff", flags, f.mac), nil
	}
	if len(args) >= 3 && args[0] == "-4" && args[2] == "route" {
		return f.routes, nil
	}
	if len(args) >= 5 && args[0] == "link" && args[3] == "address" {
		f.mac = args[4] // the set address shows up on the next `link show`
	}
	return "", nil
}

func TestRandomLocalMACFormat(t *testing.T) {
	for i := 0; i < 64; i++ {
		s, err := randomLocalMAC()
		if err != nil {
			t.Fatal(err)
		}
		hw, err := net.ParseMAC(s)
		if err != nil {
			t.Fatalf("not a MAC: %q: %v", s, err)
		}
		if hw[0]&0x01 != 0 {
			t.Fatalf("multicast bit set in %q", s)
		}
		if hw[0]&0x02 == 0 {
			t.Fatalf("locally-administered bit not set in %q", s)
		}
	}
}

func TestMACRandomizerApplyRestore(t *testing.T) {
	const orig = "52:54:00:12:34:56"
	f := &fakeIP{mac: orig, routes: "default via 192.168.178.1 dev eth0 proto dhcp src 192.168.178.47 metric 202 \n" +
		"192.168.178.0/24 dev eth0 proto kernel scope link src 192.168.178.47 \n" +
		"local 192.168.178.47 dev eth0 table local proto kernel scope host src 192.168.178.47 \n" +
		"default via 192.168.178.1 dev eth0 table 23900 linkdown \n"}
	m := newMACRandomizer("eth0", f.run)

	newMAC, err := m.Apply()
	if err != nil {
		t.Fatal(err)
	}
	if newMAC == orig || m.OriginalMAC() != orig {
		t.Fatalf("MAC %q (orig %q)", newMAC, m.OriginalMAC())
	}
	// show MAC, save routes, link state, down, address, up, then the two
	// non-kernel routes are put back (the connected and local ones come back
	// by themselves).
	want := []string{
		"link show dev eth0",
		"-4 -o route show table all dev eth0",
		"link show dev eth0",
		"link set dev eth0 down",
		"link set dev eth0 address " + newMAC,
		"link set dev eth0 up",
		"-4 route replace default via 192.168.178.1 dev eth0 proto dhcp src 192.168.178.47 metric 202",
		"-4 route replace default via 192.168.178.1 dev eth0 table 23900",
	}
	got := make([]string, len(f.calls))
	for i, c := range f.calls {
		got[i] = strings.Join(c, " ")
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	hw, _ := net.ParseMAC(newMAC)
	if hw[0]&0x02 == 0 || hw[0]&0x01 != 0 {
		t.Fatalf("set MAC %q is not locally-administered unicast", newMAC)
	}

	f.calls = nil
	m.Restore()
	if f.mac != orig {
		t.Fatalf("restore: MAC %q", f.mac)
	}
	n := 0
	for _, c := range f.calls {
		if strings.Join(c[:2], " ") == "-4 route" && c[2] == "replace" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("restore must put the routes back too, got %d: %v", n, f.calls)
	}
}

// Before networking (boot) the link is down: only the address is set.
func TestMACRandomizerBootLinkDown(t *testing.T) {
	f := &fakeIP{mac: "52:54:00:12:34:56", down: true}
	m := newMACRandomizer("eth0", f.run)
	if _, err := m.Apply(); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		j := strings.Join(c, " ")
		if strings.HasSuffix(j, " up") || strings.HasSuffix(j, " down") {
			t.Fatalf("link must stay as it is before networking: %v", f.calls)
		}
	}
}

// Apply is idempotent and Restore without Apply is a no-op.
func TestMACRandomizerIdempotent(t *testing.T) {
	f := &fakeIP{mac: "52:54:00:aa:bb:cc"}
	m := newMACRandomizer("eth0", f.run)
	first, err := m.Apply()
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Apply()
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("second Apply changed the MAC again: %q vs %q", first, second)
	}

	var never MACRandomizer
	never.Restore() // must not panic or call anything
}
