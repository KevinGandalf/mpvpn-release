package auth

import (
	"testing"
	"time"
)

func TestTOTPVector(t *testing.T) {
	// RFC 6238 test secret "12345678901234567890" base32 = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ, SHA1.
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code, err := TOTPCode(secret, time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	if code != "287082" {
		t.Fatalf("RFC6238 vector: got %s want 287082", code)
	}
}

func TestTOTPVerifySkew(t *testing.T) {
	secret := NewTOTPSecret()
	now := time.Now()
	code, _ := TOTPCode(secret, now)
	if !VerifyTOTP(secret, code) {
		t.Fatal("current code should verify")
	}
	prev, _ := TOTPCode(secret, now.Add(-30*time.Second))
	if !VerifyTOTP(secret, prev) {
		t.Fatal("previous-window code should verify (skew)")
	}
	old, _ := TOTPCode(secret, now.Add(-120*time.Second))
	if VerifyTOTP(secret, old) {
		t.Fatal("a 2-minute-old code must not verify")
	}
	if VerifyTOTP(secret, "000000") && code != "000000" {
		t.Skip("unlikely collision")
	}
}

func TestTOTPURI(t *testing.T) {
	uri := TOTPURI("ABCDEFGH", "MPVPN", "admin@box")
	if uri == "" || uri[:10] != "otpauth://" {
		t.Fatalf("uri: %s", uri)
	}
}
