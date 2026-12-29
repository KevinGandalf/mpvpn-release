package openvpn

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

// pingPayload is OpenVPN's keepalive: a data packet with this content.
var pingPayload = []byte{0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48}

// keyMaterial is the 256-byte data channel key block: two sets of a 64-byte
// cipher key and a 64-byte HMAC key (for AEAD ciphers the "HMAC" part holds
// the implicit IV).
type keyMaterial [256]byte

func (k *keyMaterial) set(i int) (cipherKey, hmacKey []byte) {
	return k[i*128 : i*128+64], k[i*128+64 : i*128+128]
}

// prf is the TLS 1.0 PRF (P_MD5 xor P_SHA1) OpenVPN uses to derive keys
// when the server does not support key export (key-derivation tls-ekm).
func prf(secret []byte, label string, seed []byte, n int) []byte {
	ls := append([]byte(label), seed...)
	half := (len(secret) + 1) / 2
	a := pHash(md5.New, secret[:half], ls, n)
	b := pHash(sha1.New, secret[len(secret)-half:], ls, n)
	for i := range a {
		a[i] ^= b[i]
	}
	return a
}

func pHash(h func() hash.Hash, secret, seed []byte, n int) []byte {
	out := make([]byte, 0, n+64)
	m := hmac.New(h, secret)
	m.Write(seed)
	a := m.Sum(nil)
	for len(out) < n {
		m.Reset()
		m.Write(a)
		m.Write(seed)
		out = append(out, m.Sum(nil)...)
		m.Reset()
		m.Write(a)
		a = m.Sum(nil)
	}
	return out[:n]
}

// dataKeys are the keys of one key id in both directions.
type dataKeys struct {
	keyID      byte
	enc, dec   cipher.AEAD
	cbc        *cbcKeys // non-AEAD (CBC + HMAC) data channel, nil for AEAD
	encIV      [8]byte
	decIV      [8]byte
	mu         sync.Mutex
	sendID     uint32
	recvReplay replay
}

func newAEAD(name string, key []byte) (cipher.AEAD, error) {
	switch name {
	case "AES-256-GCM", "AES-128-GCM":
		n := 32
		if name == "AES-128-GCM" {
			n = 16
		}
		b, err := aes.NewCipher(key[:n])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	case "CHACHA20-POLY1305":
		return chacha20poly1305.New(key[:32])
	}
	return nil, fmt.Errorf("data cipher %s is not supported", name)
}

// newDataKeys sets up the data channel for the client: it sends with key set
// 0 and receives with set 1 (verified against OpenVPN 2.6). auth is the HMAC
// digest of CBC ciphers (ignored for AEAD).
func newDataKeys(name, auth string, km *keyMaterial, keyID byte) (*dataKeys, error) {
	encKey, encIV := km.set(0)
	decKey, decIV := km.set(1)
	if isCBC(name) {
		c, err := newCBCKeys(name, auth, encKey, encIV, decKey, decIV)
		if err != nil {
			return nil, err
		}
		return &dataKeys{keyID: keyID, cbc: c, sendID: 1}, nil
	}
	enc, err := newAEAD(name, encKey)
	if err != nil {
		return nil, err
	}
	dec, err := newAEAD(name, decKey)
	if err != nil {
		return nil, err
	}
	d := &dataKeys{keyID: keyID, enc: enc, dec: dec, sendID: 1}
	copy(d.encIV[:], encIV)
	copy(d.decIV[:], decIV)
	return d, nil
}

// seal builds a data packet. peerID < 0 means P_DATA_V1.
func (d *dataKeys) seal(peerID int32, plain []byte) ([]byte, error) {
	d.mu.Lock()
	id := d.sendID
	if id == 0xffffffff {
		d.mu.Unlock()
		return nil, errors.New("data channel packet id exhausted: renegotiate")
	}
	d.sendID++
	d.mu.Unlock()

	if d.cbc != nil {
		return d.cbc.seal(d.keyID, peerID, id, plain)
	}
	var hdr []byte
	if peerID >= 0 {
		hdr = []byte{opDataV2<<3 | d.keyID, byte(peerID >> 16), byte(peerID >> 8), byte(peerID)}
	} else {
		hdr = []byte{opDataV1<<3 | d.keyID}
	}
	var nonce [12]byte
	binary.BigEndian.PutUint32(nonce[:4], id)
	copy(nonce[4:], d.encIV[:])
	out := make([]byte, len(hdr)+4+16, len(hdr)+4+16+len(plain)+16)
	copy(out, hdr)
	binary.BigEndian.PutUint32(out[len(hdr):], id)
	var ad []byte
	if peerID >= 0 {
		ad = out[:len(hdr)+4] // opcode/peer id and packet id
	} else {
		ad = out[len(hdr) : len(hdr)+4] // packet id
	}
	sealed := d.enc.Seal(nil, nonce[:], plain, ad)
	ct, tag := sealed[:len(plain)], sealed[len(plain):]
	copy(out[len(hdr)+4:], tag) // OpenVPN puts the tag before the ciphertext
	return append(out, ct...), nil
}

// open decrypts a data packet (the whole datagram).
func (d *dataKeys) open(pkt []byte) ([]byte, error) {
	op := pkt[0] >> 3
	hl := 1
	if op == opDataV2 {
		hl = 4
	}
	if d.cbc != nil {
		id, plain, err := d.cbc.open(pkt[hl:])
		if err != nil {
			return nil, err
		}
		if !d.recvReplay.accept(id) {
			return nil, errors.New("replayed data packet")
		}
		return plain, nil
	}
	if len(pkt) < hl+4+16 {
		return nil, errShort
	}
	id := binary.BigEndian.Uint32(pkt[hl:])
	var nonce [12]byte
	binary.BigEndian.PutUint32(nonce[:4], id)
	copy(nonce[4:], d.decIV[:])
	var ad []byte
	if op == opDataV2 {
		ad = pkt[:hl+4]
	} else {
		ad = pkt[hl : hl+4]
	}
	tag := pkt[hl+4 : hl+4+16]
	ct := pkt[hl+4+16:]
	buf := make([]byte, 0, len(ct)+16)
	buf = append(buf, ct...)
	buf = append(buf, tag...)
	plain, err := d.dec.Open(buf[:0], nonce[:], buf, ad)
	if err != nil {
		return nil, errors.New("data packet authentication failed")
	}
	if !d.recvReplay.accept(id) {
		return nil, errors.New("replayed data packet")
	}
	return plain, nil
}

// occExit is the OCC "exit" message (explicit-exit-notify).
var occExit = []byte{0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c, 6}

func isOCC(b []byte) bool { return len(b) > 16 && bytes.Equal(b[:16], occExit[:16]) }

func isPing(b []byte) bool { return bytes.Equal(b, pingPayload) }
