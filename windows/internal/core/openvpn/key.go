package openvpn

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// StaticKey is an "OpenVPN Static key V1" (2048 bits): two key sets of a
// 64-byte cipher key and a 64-byte HMAC key. Used by tls-auth and tls-crypt.
type StaticKey struct {
	Keys [2]struct{ Cipher, HMAC [64]byte }
}

// ParseStaticKey reads the PEM-like static key format.
func ParseStaticKey(s string) (*StaticKey, error) {
	var hexs strings.Builder
	in := false
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "-----BEGIN OpenVPN Static key V1"):
			in = true
		case strings.HasPrefix(l, "-----END OpenVPN Static key V1"):
			in = false
		case in && l != "" && l[0] != '#':
			hexs.WriteString(l)
		}
	}
	raw, err := hex.DecodeString(hexs.String())
	if err != nil {
		return nil, fmt.Errorf("not a static key: %w", err)
	}
	if len(raw) != 256 {
		return nil, fmt.Errorf("static key has %d bytes, want 256", len(raw))
	}
	k := &StaticKey{}
	for i := 0; i < 2; i++ {
		copy(k.Keys[i].Cipher[:], raw[i*128:i*128+64])
		copy(k.Keys[i].HMAC[:], raw[i*128+64:i*128+128])
	}
	return k, nil
}

// direction picks the key sets for sending and receiving. OpenVPN's key
// direction 1 ("inverse", the client side of tls-crypt) sends with set 1 and
// receives with set 0; direction 0 the other way round; -1 uses set 0 both
// ways.
func direction(dir int) (send, recv int) {
	switch dir {
	case 1:
		return 1, 0
	case 0:
		return 0, 1
	}
	return 0, 0
}

// TLSCryptV2Client is a tls-crypt-v2 client key: Kc (used like a tls-crypt
// key) and WKc, the same key wrapped with the server's key, which the client
// sends with its first packet so the server needs no per-client state.
type TLSCryptV2Client struct {
	Key StaticKey
	WKc []byte
}

// ParseTLSCryptV2Client reads "-----BEGIN OpenVPN tls-crypt-v2 client key-----".
func ParseTLSCryptV2Client(s string) (*TLSCryptV2Client, error) {
	var b64 strings.Builder
	in := false
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "-----BEGIN OpenVPN tls-crypt-v2 client key"):
			in = true
		case strings.HasPrefix(l, "-----END OpenVPN tls-crypt-v2 client key"):
			in = false
		case strings.HasPrefix(l, "-----BEGIN OpenVPN tls-crypt-v2 server key"):
			return nil, errors.New("this is the server key – the profile needs the client key")
		case in && l != "":
			b64.WriteString(l)
		}
	}
	raw, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return nil, fmt.Errorf("not a tls-crypt-v2 client key: %w", err)
	}
	// Kc (2 x (64-byte cipher key + 64-byte HMAC key)) || WKc, whose last two
	// bytes are its own length (big endian)
	if len(raw) < 256+32+2 {
		return nil, errors.New("tls-crypt-v2 client key too short")
	}
	wkc := raw[256:]
	if n := int(binary.BigEndian.Uint16(wkc[len(wkc)-2:])); n != len(wkc) {
		return nil, fmt.Errorf("tls-crypt-v2 client key: wrapped key length %d, file has %d", n, len(wkc))
	}
	k := &TLSCryptV2Client{WKc: append([]byte(nil), wkc...)}
	for i := 0; i < 2; i++ {
		copy(k.Key.Keys[i].Cipher[:], raw[i*128:i*128+64])
		copy(k.Key.Keys[i].HMAC[:], raw[i*128+64:i*128+128])
	}
	return k, nil
}

func hmacSize(digest string) (int, error) {
	switch strings.ToUpper(digest) {
	case "SHA1":
		return sha1.Size, nil
	case "SHA256":
		return sha256.Size, nil
	case "SHA512":
		return sha512.Size, nil
	}
	return 0, fmt.Errorf("auth %s is not supported for tls-auth (SHA1, SHA256, SHA512)", digest)
}

func hashFunc(digest string) (func() hash.Hash, error) {
	switch strings.ToUpper(digest) {
	case "SHA1":
		return sha1.New, nil
	case "SHA256":
		return sha256.New, nil
	case "SHA512":
		return sha512.New, nil
	}
	return nil, errors.New("unsupported digest " + digest)
}
