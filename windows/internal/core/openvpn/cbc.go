package openvpn

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// CBC data channel ("cipher AES-256-CBC" + "auth SHA…") for providers whose
// servers do not negotiate an AEAD cipher. Packet after the opcode / peer id:
//
//	HMAC(iv || ciphertext) | iv (16) | AES-CBC(packet id (4) || payload, PKCS#7)
//
// The HMAC (encrypt-then-MAC) is checked before anything is decrypted.

func isCBC(name string) bool { return strings.HasSuffix(name, "-CBC") }

type cbcKeys struct {
	enc, dec       cipher.Block
	encMAC, decMAC []byte
	h              func() hash.Hash
	macLen         int
}

func newCBCKeys(name, auth string, encKey, encMAC, decKey, decMAC []byte) (*cbcKeys, error) {
	n := 0
	switch name {
	case "AES-256-CBC":
		n = 32
	case "AES-192-CBC":
		n = 24
	case "AES-128-CBC":
		n = 16
	default:
		return nil, fmt.Errorf("data cipher %s is not supported", name)
	}
	if auth == "" {
		auth = "SHA1"
	}
	h, err := hashFunc(auth)
	if err != nil {
		return nil, fmt.Errorf("auth %s: %w", auth, err)
	}
	size, _ := hmacSize(auth)
	e, err := aes.NewCipher(encKey[:n])
	if err != nil {
		return nil, err
	}
	d, err := aes.NewCipher(decKey[:n])
	if err != nil {
		return nil, err
	}
	return &cbcKeys{enc: e, dec: d, encMAC: append([]byte(nil), encMAC[:size]...), decMAC: append([]byte(nil), decMAC[:size]...), h: h, macLen: size}, nil
}

func (c *cbcKeys) seal(keyID byte, peerID int32, id uint32, payload []byte) ([]byte, error) {
	var hdr []byte
	if peerID >= 0 {
		hdr = []byte{opDataV2<<3 | keyID, byte(peerID >> 16), byte(peerID >> 8), byte(peerID)}
	} else {
		hdr = []byte{opDataV1<<3 | keyID}
	}
	plain := make([]byte, 4, 4+len(payload)+aes.BlockSize)
	binary.BigEndian.PutUint32(plain, id)
	plain = append(plain, payload...)
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	for i := 0; i < pad; i++ {
		plain = append(plain, byte(pad))
	}
	out := make([]byte, len(hdr)+c.macLen+aes.BlockSize+len(plain))
	copy(out, hdr)
	iv := out[len(hdr)+c.macLen : len(hdr)+c.macLen+aes.BlockSize]
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	ct := out[len(hdr)+c.macLen+aes.BlockSize:]
	cipher.NewCBCEncrypter(c.enc, iv).CryptBlocks(ct, plain)
	m := hmac.New(c.h, c.encMAC)
	m.Write(iv)
	m.Write(ct)
	copy(out[len(hdr):], m.Sum(nil))
	return out, nil
}

// open checks and decrypts the part after the opcode / peer id.
func (c *cbcKeys) open(b []byte) (uint32, []byte, error) {
	if len(b) < c.macLen+2*aes.BlockSize || (len(b)-c.macLen)%aes.BlockSize != 0 {
		return 0, nil, errShort
	}
	tag, iv, ct := b[:c.macLen], b[c.macLen:c.macLen+aes.BlockSize], b[c.macLen+aes.BlockSize:]
	m := hmac.New(c.h, c.decMAC)
	m.Write(iv)
	m.Write(ct)
	if !hmac.Equal(tag, m.Sum(nil)) {
		return 0, nil, errors.New("data packet authentication failed")
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(c.dec, iv).CryptBlocks(plain, ct)
	pad := int(plain[len(plain)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(plain)-4 {
		return 0, nil, errors.New("data packet: bad padding")
	}
	for _, x := range plain[len(plain)-pad:] {
		if int(x) != pad {
			return 0, nil, errors.New("data packet: bad padding")
		}
	}
	plain = plain[:len(plain)-pad]
	return binary.BigEndian.Uint32(plain), plain[4:], nil
}
