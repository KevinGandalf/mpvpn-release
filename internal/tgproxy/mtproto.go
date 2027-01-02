package tgproxy

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"slices"
)

// The proxy transport of MTProto ("obfuscated2",
// https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation).
// It only hides the shape of the traffic and names the data centre; the
// messages inside are encrypted between app and Telegram and stay opaque here.

const initLen = 64

// ciphers derives the two AES-CTR streams of an init block: in direction of
// its sender (fwd) and back (rev). secret is nil towards Telegram itself.
func ciphers(init []byte, secret []byte) (fwd, rev cipher.Stream) {
	r := slices.Clone(init[8:56])
	slices.Reverse(r)
	mk := func(b []byte) cipher.Stream {
		key := b[:32]
		if secret != nil {
			h := sha256.New()
			h.Write(key)
			h.Write(secret)
			key = h.Sum(nil)
		}
		block, _ := aes.NewCipher(key) // 32 bytes: cannot fail
		return cipher.NewCTR(block, b[32:48])
	}
	return mk(init[8:56]), mk(r)
}

var errHandshake = errors.New("telegram proxy: bad handshake")

// acceptInit reads the app's init block: the data centre it wants and the
// framing tag, which is passed on unchanged.
func acceptInit(r io.Reader, secret []byte) (dc int16, tag [4]byte, dec, enc cipher.Stream, err error) {
	var b [initLen]byte
	if _, err = io.ReadFull(r, b[:]); err != nil {
		return
	}
	dec, enc = ciphers(b[:], secret)
	dec.XORKeyStream(b[:], b[:])
	copy(tag[:], b[56:60])
	switch tag {
	case [4]byte{0xef, 0xef, 0xef, 0xef}, [4]byte{0xee, 0xee, 0xee, 0xee}, [4]byte{0xdd, 0xdd, 0xdd, 0xdd}:
	default:
		err = errHandshake
		return
	}
	dc = int16(binary.LittleEndian.Uint16(b[60:62]))
	return
}

// dcAddr maps the number an app sends (negative: media) to an address.
func dcAddr(dc int16) (netip.AddrPort, bool) {
	n := int(dc)
	if n < 0 {
		n = -n
	}
	a, ok := dcAddrs[n]
	return a, ok
}

// newInit is the init block for a connection to Telegram.
func newInit(dc int16, tag [4]byte) (out []byte, enc, dec cipher.Stream) {
	b := make([]byte, initLen)
	for {
		_, _ = rand.Read(b)
		first, second := binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[4:])
		if b[0] == 0xef || second == 0 {
			continue
		}
		switch first { // would be taken for another transport
		case 0x44414548, 0x54534f50, 0x20544547, 0x4954504f, 0xeeeeeeee, 0xdddddddd, 0x02010316: // HEAD, POST, GET, OPTI(ONS), tags, TLS
			continue
		}
		break
	}
	copy(b[56:60], tag[:])
	binary.LittleEndian.PutUint16(b[60:62], uint16(dc))
	enc, dec = ciphers(b, nil)
	hidden := make([]byte, initLen)
	enc.XORKeyStream(hidden, b)
	copy(b[56:], hidden[56:])
	return b, enc, dec
}

// cryptConn decrypts what it reads and encrypts what it writes.
type cryptConn struct {
	io.ReadWriteCloser
	dec, enc cipher.Stream
}

func (c *cryptConn) Read(p []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(p)
	c.dec.XORKeyStream(p[:n], p[:n])
	return n, err
}

// Write encrypts in place: pipe owns the buffer.
func (c *cryptConn) Write(p []byte) (int, error) {
	c.enc.XORKeyStream(p, p)
	return c.ReadWriteCloser.Write(p)
}

// relay serves one app connection: reads its init block, connects to the data
// centre through the chosen tunnels and passes the bytes on.
func (w *Web) relay(app io.ReadWriteCloser, a *access) {
	defer app.Close()
	dc, tag, dec, enc, err := acceptInit(app, a.key)
	if err != nil {
		return
	}
	dst, ok := dcAddr(dc)
	if !ok || !Allowed(dst) {
		return
	}
	up, release, err := w.dial(netip.Addr{}, dst)
	if err != nil {
		return
	}
	defer release()
	defer up.Close()
	init, uenc, udec := newInit(dc, tag)
	if _, err := up.Write(init); err != nil {
		return
	}
	pipe(&cryptConn{app, dec, enc}, &cryptConn{up, udec, uenc}, w.opts.Load().Idle, &a.up, &a.down)
}
