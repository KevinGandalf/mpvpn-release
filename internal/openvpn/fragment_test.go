package openvpn

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"
	"time"
)

func TestFragmentRoundTrip(t *testing.T) {
	f := newFragmenter(1300)
	now := time.Now()
	for _, n := range []int{0, 1, f.max, f.max + 1, 3*f.max + 7, 1500} {
		payload := make([]byte, n)
		rand.Read(payload)
		parts := f.split(payload)
		if n <= f.max && len(parts) != 1 {
			t.Fatalf("%d bytes: %d parts", n, len(parts))
		}
		rand.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
		var got []byte
		r := newFragmenter(1300)
		for i, p := range parts {
			if len(p) > f.max+fragHdr {
				t.Fatalf("part of %d bytes", len(p))
			}
			out := r.join(p, now)
			if out != nil && i != len(parts)-1 {
				t.Fatalf("%d bytes: complete after %d of %d parts", n, i+1, len(parts))
			}
			got = out
		}
		if n > 0 && !bytes.Equal(got, payload) {
			t.Fatalf("%d bytes: reassembly differs (%d bytes)", n, len(got))
		}
	}
}

func TestFragmentWholeHeader(t *testing.T) {
	// FRAG_WHOLE: header 0, payload unchanged (what an OpenVPN server sends
	// for small packets)
	p := append([]byte{0, 0, 0, 0}, 0xfa, 0x45)
	if got := newFragmenter(1300).join(p, time.Now()); !bytes.Equal(got, []byte{0xfa, 0x45}) {
		t.Fatalf("whole: %x", got)
	}
	test := make([]byte, 4)
	binary.BigEndian.PutUint32(test, fragTest)
	if newFragmenter(1300).join(test, time.Now()) != nil {
		t.Fatal("FRAG_TEST delivered")
	}
}

func TestParseFragmentCompLZO(t *testing.T) {
	prof := profile(t, "comp-lzo no\nfragment 1300\nmssfix 1200\nauth-user-pass\n<auth-user-pass>\nu\np\n</auth-user-pass>")
	c, err := Parse(prof)
	if err != nil {
		t.Fatal(err)
	}
	if c.Fragment != 1300 || !c.CompLZO {
		t.Fatalf("fragment %d comp-lzo %v", c.Fragment, c.CompLZO)
	}
	for _, u := range c.Unsupported {
		if u == "fragment" {
			t.Fatal("fragment listed as unsupported")
		}
	}
}
