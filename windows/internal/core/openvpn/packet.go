package openvpn

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"sync"
	"time"
)

// Opcodes (high 5 bits of the first byte; the low 3 bits are the key id).
const (
	opSoftResetV1        = 3
	opControlV1          = 4
	opAckV1              = 5
	opDataV1             = 6
	opHardResetClientV2  = 7
	opHardResetServerV2  = 8
	opDataV2             = 9
	opHardResetClientV3  = 10 // tls-crypt-v2: reset with the wrapped client key appended
	opControlWKCV1       = 11 // tls-crypt-v2: control packet with the wrapped client key
	maxAcksPerPacket     = 4
	controlPayloadMax    = 1000 // TLS bytes per control packet (keeps datagrams below ~1250)
	sessionIDLen         = 8
	replayWindow         = 128
	errShortPacketString = "short control packet"
)

var errShort = errors.New(errShortPacketString)

type sessionID [sessionIDLen]byte

// ctrlPacket is a control channel packet (everything but data).
type ctrlPacket struct {
	op, keyID byte
	session   sessionID // sender's session id
	acks      []uint32
	remote    sessionID // receiver's session id, present when acks are
	id        uint32    // message packet id (not for P_ACK)
	payload   []byte
}

func isControl(op byte) bool {
	return op == opSoftResetV1 || op == opControlV1 || op == opAckV1 || op == opHardResetClientV2 || op == opHardResetServerV2 || op == opHardResetClientV3 || op == opControlWKCV1
}

// body is the part after opcode and session id.
func (p *ctrlPacket) body() []byte {
	b := make([]byte, 0, 1+4*len(p.acks)+8+4+len(p.payload))
	b = append(b, byte(len(p.acks)))
	for _, a := range p.acks {
		b = binary.BigEndian.AppendUint32(b, a)
	}
	if len(p.acks) > 0 {
		b = append(b, p.remote[:]...)
	}
	if p.op != opAckV1 {
		b = binary.BigEndian.AppendUint32(b, p.id)
	}
	return append(b, p.payload...)
}

func parseBody(op byte, b []byte, p *ctrlPacket) error {
	if len(b) < 1 {
		return errShort
	}
	n := int(b[0])
	b = b[1:]
	if len(b) < 4*n {
		return errShort
	}
	for i := 0; i < n; i++ {
		p.acks = append(p.acks, binary.BigEndian.Uint32(b[4*i:]))
	}
	b = b[4*n:]
	if n > 0 {
		if len(b) < sessionIDLen {
			return errShort
		}
		copy(p.remote[:], b)
		b = b[sessionIDLen:]
	}
	if op != opAckV1 {
		if len(b) < 4 {
			return errShort
		}
		p.id = binary.BigEndian.Uint32(b)
		b = b[4:]
	}
	p.payload = append([]byte(nil), b...)
	return nil
}

// wrapper protects control packets: nothing, tls-auth (HMAC) or tls-crypt
// (HMAC + encryption). tls-auth and tls-crypt also carry a replay-protected
// packet id and time.
type wrapper interface {
	wrap(p *ctrlPacket) []byte
	unwrap(b []byte) (*ctrlPacket, error)
}

type plainWrap struct{}

func (plainWrap) wrap(p *ctrlPacket) []byte {
	b := []byte{p.op<<3 | p.keyID}
	b = append(b, p.session[:]...)
	return append(b, p.body()...)
}

func (plainWrap) unwrap(b []byte) (*ctrlPacket, error) {
	if len(b) < 1+sessionIDLen {
		return nil, errShort
	}
	p := &ctrlPacket{op: b[0] >> 3, keyID: b[0] & 7}
	copy(p.session[:], b[1:])
	return p, parseBody(p.op, b[1+sessionIDLen:], p)
}

// replay is the packet id state of one direction of tls-auth/tls-crypt.
type replay struct {
	mu      sync.Mutex
	next    uint32 // sending
	start   uint32 // net time of this session
	highest uint32 // receiving
	seen    [replayWindow]bool
}

func newReplay() *replay { return &replay{next: 1, start: uint32(time.Now().Unix())} }

func (r *replay) nextID() (uint32, uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := r.next
	r.next++
	return id, r.start
}

// accept checks a received packet id against the sliding window.
func (r *replay) accept(id uint32) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id == 0 {
		return false
	}
	switch {
	case id > r.highest:
		for i := r.highest + 1; i <= id && i-r.highest <= replayWindow; i++ {
			r.seen[i%replayWindow] = false
		}
		r.highest = id
		r.seen[id%replayWindow] = true
		return true
	case r.highest-id >= replayWindow:
		return false
	case r.seen[id%replayWindow]:
		return false
	}
	r.seen[id%replayWindow] = true
	return true
}

// tls-auth: op | session | HMAC | packet id | time | body, the HMAC covering
// packet id | time | op | session | body.
type authWrap struct {
	sendKey, recvKey []byte
	h                func() hash.Hash
	size             int
	out, in          *replay
}

func newAuthWrap(k *StaticKey, dir int, digest string) (*authWrap, error) {
	h, err := hashFunc(digest)
	if err != nil {
		return nil, err
	}
	size, _ := hmacSize(digest)
	s, r := direction(dir)
	return &authWrap{sendKey: k.Keys[s].HMAC[:size], recvKey: k.Keys[r].HMAC[:size], h: h, size: size, out: newReplay(), in: &replay{}}, nil
}

func (w *authWrap) mac(key []byte, pidTime []byte, opSess []byte, body []byte) []byte {
	m := hmac.New(w.h, key)
	m.Write(pidTime)
	m.Write(opSess)
	m.Write(body)
	return m.Sum(nil)
}

func (w *authWrap) wrap(p *ctrlPacket) []byte {
	id, t := w.out.nextID()
	pt := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, id), t)
	opSess := append([]byte{p.op<<3 | p.keyID}, p.session[:]...)
	body := p.body()
	b := append([]byte(nil), opSess...)
	b = append(b, w.mac(w.sendKey, pt, opSess, body)...)
	b = append(b, pt...)
	return append(b, body...)
}

func (w *authWrap) unwrap(b []byte) (*ctrlPacket, error) {
	hdr := 1 + sessionIDLen
	if len(b) < hdr+w.size+8 {
		return nil, errShort
	}
	opSess := b[:hdr]
	tag := b[hdr : hdr+w.size]
	pt := b[hdr+w.size : hdr+w.size+8]
	body := b[hdr+w.size+8:]
	if !hmac.Equal(tag, w.mac(w.recvKey, pt, opSess, body)) {
		return nil, errors.New("tls-auth: HMAC mismatch (wrong key or key-direction)")
	}
	if !w.in.accept(binary.BigEndian.Uint32(pt)) {
		return nil, errors.New("tls-auth: replayed packet")
	}
	p := &ctrlPacket{op: b[0] >> 3, keyID: b[0] & 7}
	copy(p.session[:], b[1:])
	return p, parseBody(p.op, body, p)
}

// tls-crypt: op | session | packet id | time | tag | AES-256-CTR(body), the
// tag being HMAC-SHA256 over op | session | packet id | time | body and its
// first 16 bytes the CTR IV.
type cryptWrap struct {
	sendCipher, recvCipher cipher.Block
	sendMAC, recvMAC       []byte
	out, in                *replay
	wkc                    []byte // tls-crypt-v2 wrapped client key (nil for tls-crypt)
}

func newCryptWrap(k *StaticKey, client bool) (*cryptWrap, error) {
	s, r := direction(0)
	if client {
		s, r = direction(1)
	}
	sc, err := aes.NewCipher(k.Keys[s].Cipher[:32])
	if err != nil {
		return nil, err
	}
	rc, err := aes.NewCipher(k.Keys[r].Cipher[:32])
	if err != nil {
		return nil, err
	}
	return &cryptWrap{sendCipher: sc, recvCipher: rc, sendMAC: k.Keys[s].HMAC[:32], recvMAC: k.Keys[r].HMAC[:32], out: newReplay(), in: &replay{}}, nil
}

func (w *cryptWrap) wrap(p *ctrlPacket) []byte {
	id, t := w.out.nextID()
	hdr := []byte{p.op<<3 | p.keyID}
	hdr = append(hdr, p.session[:]...)
	hdr = binary.BigEndian.AppendUint32(hdr, id)
	hdr = binary.BigEndian.AppendUint32(hdr, t)
	body := p.body()
	m := hmac.New(sha256.New, w.sendMAC)
	m.Write(hdr)
	m.Write(body)
	tag := m.Sum(nil)
	ct := make([]byte, len(body))
	cipher.NewCTR(w.sendCipher, tag[:16]).XORKeyStream(ct, body)
	out := append(hdr, tag...)
	out = append(out, ct...)
	if w.wkc != nil && (p.op == opHardResetClientV3 || p.op == opControlWKCV1) {
		out = append(out, w.wkc...) // tls-crypt-v2: the server unwraps our key from it
	}
	return out
}

func (w *cryptWrap) unwrap(b []byte) (*ctrlPacket, error) {
	hdr := 1 + sessionIDLen + 8
	if len(b) < hdr+32 {
		return nil, errShort
	}
	tag := b[hdr : hdr+32]
	body := make([]byte, len(b)-hdr-32)
	cipher.NewCTR(w.recvCipher, tag[:16]).XORKeyStream(body, b[hdr+32:])
	m := hmac.New(sha256.New, w.recvMAC)
	m.Write(b[:hdr])
	m.Write(body)
	if !hmac.Equal(tag, m.Sum(nil)) {
		return nil, errors.New("tls-crypt: authentication failed (wrong key)")
	}
	if !w.in.accept(binary.BigEndian.Uint32(b[1+sessionIDLen:])) {
		return nil, errors.New("tls-crypt: replayed packet")
	}
	p := &ctrlPacket{op: b[0] >> 3, keyID: b[0] & 7}
	copy(p.session[:], b[1:])
	return p, parseBody(p.op, body, p)
}

func newWrapper(c *Config) (wrapper, error) {
	switch {
	case c.TLSCryptV2 != nil:
		w, err := newCryptWrap(&c.TLSCryptV2.Key, true)
		if err != nil {
			return nil, err
		}
		w.wkc = c.TLSCryptV2.WKc
		return w, nil
	case c.TLSCrypt != nil:
		return newCryptWrap(c.TLSCrypt, true)
	case c.TLSAuth != nil:
		return newAuthWrap(c.TLSAuth, c.KeyDirection, c.Auth)
	}
	return plainWrap{}, nil
}

func opName(op byte) string {
	switch op {
	case opSoftResetV1:
		return "P_CONTROL_SOFT_RESET_V1"
	case opControlV1:
		return "P_CONTROL_V1"
	case opAckV1:
		return "P_ACK_V1"
	case opDataV1:
		return "P_DATA_V1"
	case opHardResetClientV2:
		return "P_CONTROL_HARD_RESET_CLIENT_V2"
	case opHardResetServerV2:
		return "P_CONTROL_HARD_RESET_SERVER_V2"
	case opHardResetClientV3:
		return "P_CONTROL_HARD_RESET_CLIENT_V3"
	case opControlWKCV1:
		return "P_CONTROL_WKC_V1"
	case opDataV2:
		return "P_DATA_V2"
	}
	return fmt.Sprintf("op%d", op)
}
