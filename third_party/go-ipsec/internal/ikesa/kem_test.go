package ikesa

import (
	"bytes"
	"testing"
)

// MPVPN patch: ML-KEM additional key exchange.
func TestKEMRoundTrip(t *testing.T) {
	for _, m := range []uint16{KEMMLKEM768, KEMMLKEM1024} {
		k, err := NewKEM(m)
		if err != nil {
			t.Fatal(err)
		}
		want := map[uint16]int{KEMMLKEM768: 1184, KEMMLKEM1024: 1568}[m]
		if len(k.Public) != want {
			t.Fatalf("%s: encapsulation key %d bytes, want %d", KEMName(m), len(k.Public), want)
		}
		ss, ct, err := Encapsulate(m, k.Public)
		if err != nil {
			t.Fatal(err)
		}
		got, err := k.Decapsulate(ct)
		if err != nil || !bytes.Equal(got, ss) || len(ss) != 32 {
			t.Fatalf("%s: decapsulate %x %v, want %x", KEMName(m), got, err, ss)
		}
		if _, err := k.Decapsulate(ct[:len(ct)-1]); err == nil {
			t.Fatalf("%s: short ciphertext accepted", KEMName(m))
		}
		if _, _, err := Encapsulate(m, k.Public[:100]); err == nil {
			t.Fatalf("%s: short encapsulation key accepted", KEMName(m))
		}
	}
	if _, err := NewKEM(35); err == nil {
		t.Fatal("ML-KEM-512 should be unsupported")
	}
}

// RFC 9370 §2.2.2: SKEYSEED(n) = prf(SK_d(n-1), SK(n) | Ni | Nr), expanded
// with the unchanged SPIs and nonces.
func TestDeriveAdditional(t *testing.T) {
	ni, nr := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	var s IKESA
	if err := s.Derive(SuiteAESGCM256, Initiator, 11, 22, ni, nr, bytes.Repeat([]byte{3}, 32)); err != nil {
		t.Fatal(err)
	}
	ss := bytes.Repeat([]byte{4}, 32)
	n, err := s.DeriveAdditional(ss, ni, nr)
	if err != nil {
		t.Fatal(err)
	}
	var want IKESA
	seed := append(append(append([]byte{}, ss...), ni...), nr...)
	if err := want.deriveFromSKEYSEED(SuiteAESGCM256, Initiator, 11, 22, ni, nr, prf(s.SKd, seed)); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(n.SKd, want.SKd) || !bytes.Equal(n.SKpi, want.SKpi) || !bytes.Equal(n.SKer, want.SKer) {
		t.Fatal("DeriveAdditional differs from the RFC 9370 formula")
	}
	if bytes.Equal(n.SKd, s.SKd) || n.InitiatorSPI != 11 || n.ResponderSPI != 22 || n.Suite != SuiteAESGCM256 {
		t.Fatal("keys not updated or SA parameters changed")
	}
	// rekey: SK(0) | Ni | Nr | SK(1)
	r, err := DeriveRekeyIKE(SuiteAESGCM256, s.SKd, Initiator, 5, 6, ni, nr, ss, ss)
	if err != nil {
		t.Fatal(err)
	}
	seed = append(append(append(append([]byte{}, ss...), ni...), nr...), ss...)
	var wr IKESA
	_ = wr.deriveFromSKEYSEED(SuiteAESGCM256, Initiator, 5, 6, ni, nr, prf(s.SKd, seed))
	if !bytes.Equal(r.SKd, wr.SKd) {
		t.Fatal("DeriveRekeyIKE with an additional secret differs from RFC 9370 §2.2.4")
	}
}
