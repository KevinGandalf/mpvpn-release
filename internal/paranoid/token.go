// Package paranoid is the paranoid emergency mode: a dead-man switch with a
// short interval (minutes to days) that the owner keeps alive from far away by
// "knocking" – a login attempt on an ordinary-looking mail or DNS port that
// carries an authenticated token. Without a valid knock in time the box runs
// the emergency action (kill switch closed, uplinks down; RAM disk: keys
// wiped, power off).
//
// To anyone watching, a knock is a failed IMAP/SMTP login or a DNS lookup
// that does not exist: the answer is the same with and without a valid token.
package paranoid

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"time"
)

// KeySize is the length of the shared knock key.
const KeySize = 32

// MaxSkew is how far the knock clock may be off.
const MaxSkew = 5 * time.Minute

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewKey returns a random knock key (base64).
func NewKey() string {
	k := make([]byte, KeySize)
	_, _ = rand.Read(k)
	return base64.StdEncoding.EncodeToString(k)
}

// ParseKey decodes a base64 knock key.
func ParseKey(s string) ([]byte, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) < 16 {
		return nil, errors.New("paranoid: knock key must be base64, at least 16 bytes")
	}
	return k, nil
}

// Token builds a knock token: unix time (8) | nonce (8) | HMAC-SHA256 (16),
// base32 lower case without padding – 52 characters, valid as a password, a
// SASL credential and a DNS label.
func Token(key []byte, now time.Time) string {
	var raw [32]byte
	binary.BigEndian.PutUint64(raw[:8], uint64(now.Unix()))
	_, _ = rand.Read(raw[8:16])
	m := hmac.New(sha256.New, key)
	m.Write(raw[:16])
	copy(raw[16:], m.Sum(nil)[:16])
	return strings.ToLower(b32.EncodeToString(raw[:]))
}

// verifier checks tokens and refuses replays.
type verifier struct {
	mu   sync.Mutex
	key  []byte
	seen map[[8]byte]time.Time
	now  func() time.Time
}

func newVerifier(key []byte) *verifier {
	return &verifier{key: key, seen: map[[8]byte]time.Time{}, now: time.Now}
}

func (v *verifier) check(tok string) bool {
	raw, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(tok)))
	if err != nil || len(raw) != 32 || len(v.key) == 0 {
		return false
	}
	m := hmac.New(sha256.New, v.key)
	m.Write(raw[:16])
	if !hmac.Equal(m.Sum(nil)[:16], raw[16:]) {
		return false
	}
	ts := time.Unix(int64(binary.BigEndian.Uint64(raw[:8])), 0)
	now := v.now()
	if d := now.Sub(ts); d > MaxSkew || d < -MaxSkew {
		return false
	}
	var nonce [8]byte
	copy(nonce[:], raw[8:16])
	v.mu.Lock()
	defer v.mu.Unlock()
	for n, t := range v.seen {
		if now.Sub(t) > 2*MaxSkew {
			delete(v.seen, n)
		}
	}
	if _, dup := v.seen[nonce]; dup {
		return false
	}
	v.seen[nonce] = now
	return true
}
