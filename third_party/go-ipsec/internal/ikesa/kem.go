package ikesa

// ML-KEM as an IKEv2 key exchange method (draft-ietf-ipsecme-ikev2-mlkem,
// FIPS 203), used as an Additional Key Exchange (RFC 9370) next to the
// classic DH of IKE_SA_INIT – a hybrid, post-quantum IKE SA.
//
// MPVPN patch: not part of upstream go-ipsec.

import (
	"crypto/mlkem"
	"fmt"

	"github.com/n0madic/go-ipsec/internal/secretmem"
)

// KE method IDs (Transform Type 4 registry) of the KEMs implemented here.
const (
	KEMMLKEM768  uint16 = 36
	KEMMLKEM1024 uint16 = 37
)

// SupportedKEM reports whether id is an ML-KEM parameter set this package runs.
func SupportedKEM(id uint16) bool { return id == KEMMLKEM768 || id == KEMMLKEM1024 }

// KEMName is the conventional (strongSwan-style) name of a KE method.
func KEMName(id uint16) string {
	switch id {
	case KEMMLKEM768:
		return "mlkem768"
	case KEMMLKEM1024:
		return "mlkem1024"
	case 0:
		return "none"
	default:
		return fmt.Sprintf("ke-%d", id)
	}
}

// KEM is the initiator side of one ML-KEM exchange: a fresh decapsulation key
// whose encapsulation key (Public) goes into KEi; the responder answers with a
// ciphertext in KEr.
type KEM struct {
	Method uint16
	Public []byte // encapsulation key, FIPS 203 ByteEncode (1184 or 1568 bytes)

	dk768  *mlkem.DecapsulationKey768
	dk1024 *mlkem.DecapsulationKey1024
}

// NewKEM generates a fresh, single-use ML-KEM key pair. It is independent of
// the DH key pair of the same IKE SA (own randomness, never a shared seed).
func NewKEM(method uint16) (*KEM, error) {
	var k *KEM
	var err error
	secretmem.Do(func() {
		switch method {
		case KEMMLKEM768:
			var dk *mlkem.DecapsulationKey768
			if dk, err = mlkem.GenerateKey768(); err == nil {
				k = &KEM{Method: method, Public: dk.EncapsulationKey().Bytes(), dk768: dk}
			}
		case KEMMLKEM1024:
			var dk *mlkem.DecapsulationKey1024
			if dk, err = mlkem.GenerateKey1024(); err == nil {
				k = &KEM{Method: method, Public: dk.EncapsulationKey().Bytes(), dk1024: dk}
			}
		default:
			err = fmt.Errorf("ikesa: unsupported KEM %d", method)
		}
	})
	return k, err
}

// Decapsulate returns the 32-byte shared secret for the responder's
// ciphertext. The length check is the FIPS 203 §7.3 ciphertext type check;
// a tampered ciphertext of the right length yields a different secret
// (implicit rejection), so the following AUTH or ICV check fails.
func (k *KEM) Decapsulate(ct []byte) ([]byte, error) {
	var ss []byte
	var err error
	secretmem.Do(func() {
		switch {
		case k.dk768 != nil:
			ss, err = k.dk768.Decapsulate(ct)
		case k.dk1024 != nil:
			ss, err = k.dk1024.Decapsulate(ct)
		default:
			err = fmt.Errorf("ikesa: KEM %d has no key", k.Method)
		}
	})
	if err != nil {
		return nil, fmt.Errorf("ikesa: %s ciphertext invalid: %w", KEMName(k.Method), err)
	}
	return ss, nil
}

// Encapsulate is the responder side: it validates the peer's encapsulation
// key (FIPS 203 §7.2) and returns the shared secret and the ciphertext for
// KEr. Every call uses fresh randomness.
func Encapsulate(method uint16, ek []byte) (shared, ct []byte, err error) {
	secretmem.Do(func() {
		switch method {
		case KEMMLKEM768:
			var k *mlkem.EncapsulationKey768
			if k, err = mlkem.NewEncapsulationKey768(ek); err == nil {
				shared, ct = k.Encapsulate()
			}
		case KEMMLKEM1024:
			var k *mlkem.EncapsulationKey1024
			if k, err = mlkem.NewEncapsulationKey1024(ek); err == nil {
				shared, ct = k.Encapsulate()
			}
		default:
			err = fmt.Errorf("ikesa: unsupported KEM %d", method)
		}
	})
	if err != nil {
		return nil, nil, fmt.Errorf("ikesa: %s encapsulation key invalid: %w", KEMName(method), err)
	}
	return shared, ct, nil
}

// DeriveAdditional is the RFC 9370 §2.2.2 key update after the n-th
// additional key exchange of the initial IKE SA (one IKE_INTERMEDIATE):
//
//	SKEYSEED(n) = prf(SK_d(n-1), SK(n) | Ni | Nr)
//	{SK_d(n) | SK_ai(n) | ... | SK_pr(n)} = prf+(SKEYSEED(n), Ni | Nr | SPIi | SPIr)
//
// It returns a new IKESA with the same suite, role and SPIs; the receiver is
// left unchanged (the caller still needs its SK_p* for the IntAuth chain).
func (s *IKESA) DeriveAdditional(shared, nonceI, nonceR []byte) (*IKESA, error) {
	if len(shared) == 0 {
		return nil, fmt.Errorf("ikesa: empty additional key exchange secret")
	}
	var n *IKESA
	var derr error
	secretmem.Do(func() {
		seed := make([]byte, 0, len(shared)+len(nonceI)+len(nonceR))
		seed = append(seed, shared...)
		seed = append(seed, nonceI...)
		seed = append(seed, nonceR...)
		skeyseed := prf(s.SKd, seed)
		n = &IKESA{}
		derr = n.deriveFromSKEYSEED(s.Suite, s.Role, s.InitiatorSPI, s.ResponderSPI, nonceI, nonceR, skeyseed)
	})
	if derr != nil {
		return nil, derr
	}
	return n, nil
}
