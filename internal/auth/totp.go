package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// RFC 6238 TOTP (SHA-1, 6 digits, 30-second step) – the scheme every
// authenticator app (Google Authenticator, Aegis, 1Password, …) implements.

const (
	totpDigits = 6
	totpStep   = 30 * time.Second
	totpSkew   = 1 // accept the previous and next window (clock drift)
)

var totpEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a fresh base32 secret (160 bit).
func NewTOTPSecret() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return totpEnc.EncodeToString(b)
}

// TOTPURI is the otpauth:// URI for a QR code.
func TOTPURI(secret, issuer, account string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TOTPCode computes the code for a point in time.
func TOTPCode(secret string, t time.Time) (string, error) {
	key, err := totpEnc.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return "", fmt.Errorf("invalid TOTP secret")
	}
	counter := uint64(t.Unix()) / uint64(totpStep.Seconds())
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[off]&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])) % 1_000_000
	return fmt.Sprintf("%06d", code), nil
}

// VerifyTOTP checks a user code against the secret, allowing ±1 window.
func VerifyTOTP(secret, code string) bool {
	_, ok := verifyTOTPStep(secret, code, time.Now())
	return ok
}

// verifyTOTPStep checks a code within ±totpSkew steps and returns the time
// step it belongs to (used to refuse a code that was already used).
func verifyTOTPStep(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return 0, false
	}
	for i := -totpSkew; i <= totpSkew; i++ {
		at := now.Add(time.Duration(i) * totpStep)
		want, err := TOTPCode(secret, at)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return at.Unix() / int64(totpStep/time.Second), true
		}
	}
	return 0, false
}
