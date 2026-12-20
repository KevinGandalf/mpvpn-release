package session

import (
	"encoding/binary"
	"testing"

	"github.com/n0madic/go-ipsec/internal/ikemsg"
	"github.com/n0madic/go-ipsec/internal/ikesa"
)

// MPVPN patch: RFC 9370 / RFC 9242 helpers.

func TestWithAddKE(t *testing.T) {
	base := buildProposals(nil, ikeSuites, ikemsg.DH_X25519)
	if got := withAddKE(base, 0, true); len(got) != len(base) {
		t.Fatal("method 0 must leave the offer alone")
	}
	req := withAddKE(base, ikemsg.KE_MLKEM768, false)
	if len(req) != len(base) {
		t.Fatalf("required: %d proposals", len(req))
	}
	for i, p := range req {
		if p.Number != uint8(i+1) || len(p.ByType(ikemsg.TransformADDKE1)) != 1 || p.ByType(ikemsg.TransformADDKE1)[0].ID != ikemsg.KE_MLKEM768 {
			t.Fatalf("proposal %d: %+v", i, p)
		}
	}
	if len(base[0].ByType(ikemsg.TransformADDKE1)) != 0 {
		t.Fatal("base proposals modified")
	}
	opt := withAddKE(base, ikemsg.KE_MLKEM768, true)
	if len(opt) != 2*len(base) || len(opt[len(base)].ByType(ikemsg.TransformADDKE1)) != 0 || opt[len(opt)-1].Number != uint8(len(opt)) {
		t.Fatalf("optional: classic proposals must follow, renumbered: %+v", opt)
	}
}

func TestSelectedAddKE(t *testing.T) {
	sel := func(ts ...ikemsg.Transform) ikemsg.Proposal {
		p := buildProposalForSuite(1, ikeSuites[0], nil, ikemsg.DH_X25519)
		p.Transforms = append(p.Transforms, ts...)
		return p
	}
	ke := func(t ikemsg.TransformType, id uint16) ikemsg.Transform { return ikemsg.Transform{Type: t, ID: id} }
	for _, tc := range []struct {
		name     string
		p        ikemsg.Proposal
		optional bool
		want     uint16
		err      bool
	}{
		{"chosen", sel(ke(ikemsg.TransformADDKE1, 36)), false, 36, false},
		{"none-optional", sel(), true, 0, false},
		{"none-required", sel(), false, 0, true},
		{"explicit-none-required", sel(ke(ikemsg.TransformADDKE1, 0)), false, 0, true},
		{"other-kem", sel(ke(ikemsg.TransformADDKE1, 37)), true, 0, true},
		{"addke2", sel(ke(ikemsg.TransformADDKE1, 36), ke(ikemsg.TransformADDKE1+1, 36)), true, 0, true},
		{"two-addke1", sel(ke(ikemsg.TransformADDKE1, 36), ke(ikemsg.TransformADDKE1, 36)), true, 0, true},
	} {
		got, err := selectedAddKE(tc.p, 36, tc.optional)
		if (err != nil) != tc.err || got != tc.want {
			t.Errorf("%s: %d %v", tc.name, got, err)
		}
	}
}

func TestPickAddKE(t *testing.T) {
	prop := func(ts ...ikemsg.Transform) ikemsg.Proposal { return ikemsg.Proposal{Transforms: ts} }
	a1 := func(id uint16) ikemsg.Transform { return ikemsg.Transform{Type: ikemsg.TransformADDKE1, ID: id} }
	for _, tc := range []struct {
		name   string
		p      ikemsg.Proposal
		prefer uint16
		want   uint16
		ok     bool
	}{
		{"classic", prop(), 36, 0, true},
		{"prefer", prop(a1(37), a1(36)), 36, 36, true},
		{"any-supported", prop(a1(99), a1(37)), 0, 37, true},
		{"none-allowed", prop(a1(99), a1(0)), 36, 0, true},
		{"unsupported", prop(a1(99)), 36, 0, false},
		{"addke2-required", prop(a1(36), ikemsg.Transform{Type: ikemsg.TransformADDKE1 + 1, ID: 36}), 36, 0, false},
		{"addke2-optional", prop(a1(36), ikemsg.Transform{Type: ikemsg.TransformADDKE1 + 1, ID: 0}), 36, 36, true},
	} {
		got, ok := pickAddKE(tc.p, tc.prefer)
		if ok != tc.ok || got != tc.want {
			t.Errorf("%s: %d %v", tc.name, got, ok)
		}
	}
}

// RFC 9242 §3.3.2: A runs through the SK generic header with both Length
// fields covering only A and the plaintext P.
func TestIntAuthChunk(t *testing.T) {
	var sa ikesa.IKESA
	if err := sa.Derive(ikesa.SuiteAESGCM256, ikesa.Initiator, 1, 2, make([]byte, 32), make([]byte, 32), make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	inner := ikemsg.Payloads{&ikemsg.KEPayload{Group: 36, Data: make([]byte, 1184)}}
	raw, plain, skLen, err := encodeSKPlain(&sa, 1, 2, ikemsg.ExchangeIKEIntermediate, ikemsg.FlagInitiator, 1, inner)
	if err != nil {
		t.Fatal(err)
	}
	c := intAuthChunk(raw, skLen, plain)
	aLen := len(raw) - skLen
	if aLen != 28+4 || len(c) != aLen+len(plain) {
		t.Fatalf("A %d bytes, chunk %d", aLen, len(c))
	}
	if binary.BigEndian.Uint32(c[24:28]) != uint32(len(c)) || binary.BigEndian.Uint16(c[aLen-2:aLen]) != uint16(4+len(plain)) {
		t.Fatal("length fields not adjusted")
	}
	if binary.BigEndian.Uint32(raw[24:28]) != uint32(len(raw)) {
		t.Fatal("raw message modified")
	}
	// decodeSKPlain returns the same plaintext from the peer's view
	var rsa ikesa.IKESA
	_ = rsa.Derive(ikesa.SuiteAESGCM256, ikesa.Responder, 1, 2, make([]byte, 32), make([]byte, 32), make([]byte, 32))
	_, p2, sk2, _, err := decodeSKPlain(&rsa, raw)
	if err != nil || sk2 != skLen || string(p2) != string(plain) {
		t.Fatalf("decodeSKPlain: %v", err)
	}
}
