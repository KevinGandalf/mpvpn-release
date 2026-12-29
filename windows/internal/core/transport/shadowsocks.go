package transport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// Shadowsocks AEAD UDP (SIP004), own implementation:
//
//	packet = salt || AEAD_seal(subkey, nonce = 0, socks_addr(target) || payload)
//	key    = EVP_BytesToKey(MD5, password)        (key length of the cipher)
//	subkey = HKDF-SHA1(key, salt, "ss-subkey")    (salt is random, key length)
//
// Every datagram has a fresh salt, so the zero nonce is never reused with the
// same subkey. Shadowsocks-2022 (2022-blake3-*) uses a different format and
// is not supported.

type ssCipher struct {
	keyLen int
	aead   func(key []byte) (cipher.AEAD, error)
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

var ssCiphers = map[string]ssCipher{
	"aes-128-gcm":            {16, gcm},
	"aes-192-gcm":            {24, gcm},
	"aes-256-gcm":            {32, gcm},
	"chacha20-ietf-poly1305": {32, chacha20poly1305.New},
}

func cipherFor(method string) (ssCipher, error) {
	if c, ok := ssCiphers[method]; ok {
		return c, nil
	}
	if strings.HasPrefix(method, "2022-") {
		return ssCipher{}, fmt.Errorf("Shadowsocks-2022 (%s) is not supported yet; use aes-256-gcm or chacha20-ietf-poly1305", method)
	}
	return ssCipher{}, fmt.Errorf("unsupported Shadowsocks method %q (aes-128-gcm, aes-192-gcm, aes-256-gcm, chacha20-ietf-poly1305)", method)
}

// evpBytesToKey is OpenSSL's EVP_BytesToKey with MD5 and one round, as every
// Shadowsocks implementation derives the master key from the password.
func evpBytesToKey(password string, keyLen int) []byte {
	var out, prev []byte
	for len(out) < keyLen {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:keyLen]
}

// ssCodec seals and opens Shadowsocks AEAD UDP packets.
type ssCodec struct {
	c   ssCipher
	key []byte
}

func newSSCodec(method, password string) (*ssCodec, error) {
	c, err := cipherFor(method)
	if err != nil {
		return nil, err
	}
	return &ssCodec{c: c, key: evpBytesToKey(password, c.keyLen)}, nil
}

func (s *ssCodec) aead(salt []byte) (cipher.AEAD, error) {
	sub := make([]byte, s.c.keyLen)
	if _, err := io.ReadFull(hkdf.New(sha1.New, s.key, salt, []byte("ss-subkey")), sub); err != nil {
		return nil, err
	}
	return s.c.aead(sub)
}

// seal encrypts plain (socks address + payload) into a new packet.
func (s *ssCodec) seal(plain []byte) ([]byte, error) {
	salt := make([]byte, s.c.keyLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	a, err := s.aead(salt)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	return a.Seal(salt, nonce, plain, nil), nil
}

var errSSShort = errors.New("shadowsocks: packet too short")

// open decrypts a packet; the result starts with the socks address.
func (s *ssCodec) open(pkt []byte) ([]byte, error) {
	if len(pkt) < s.c.keyLen {
		return nil, errSSShort
	}
	salt := pkt[:s.c.keyLen]
	a, err := s.aead(salt)
	if err != nil {
		return nil, err
	}
	if len(pkt) < s.c.keyLen+a.Overhead() {
		return nil, errSSShort
	}
	nonce := make([]byte, a.NonceSize())
	return a.Open(nil, nonce, pkt[s.c.keyLen:], nil)
}
