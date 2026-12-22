package openvpn

import (
	"encoding/binary"
	"sync"
	"time"
)

// OpenVPN's internal fragmentation ("fragment N", e.g. ExpressVPN profiles):
// every data packet carries a 4-byte header in front of the (compression
// framed) payload, inside the encryption (OpenVPN fragment.h):
//
//	bits  0-1   type: 0 whole, 1 not last, 2 last, 3 test
//	bits  2-9   sequence id (per fragmented packet)
//	bits 10-14  fragment id (index)
//	bits 15-28  last fragment only: max fragment size >> 2
const (
	fragWhole   = 0
	fragNotLast = 1
	fragLast    = 2
	fragTest    = 3

	fragHdr      = 4
	fragMaxParts = 32 // 5-bit fragment id
	fragBufs     = 25 // packets reassembled at once (OpenVPN N_FRAG_BUF)
	fragTimeout  = 10 * time.Second
	// fragOverhead: room for the data channel's own framing (opcode, peer
	// id, packet id, tag / IV + HMAC) within "fragment N"
	fragOverhead = 64
)

type fragPart struct {
	seq     byte
	size    int // size of every fragment but the last
	got     uint32
	last    int // index of the last fragment, -1: not seen yet
	buf     []byte
	end     int
	started time.Time
}

// fragmenter splits outgoing and joins incoming packets.
type fragmenter struct {
	max int // largest payload of one fragment (multiple of 4)

	mu    sync.Mutex
	seq   byte
	parts []*fragPart
}

func newFragmenter(fragment int) *fragmenter {
	m := (fragment - fragHdr - fragOverhead) &^ 3
	if m < 64 {
		m = 64
	}
	return &fragmenter{max: m}
}

// split returns the packets to encrypt for payload.
func (f *fragmenter) split(payload []byte) [][]byte {
	if len(payload) <= f.max {
		return [][]byte{append(make([]byte, fragHdr, fragHdr+len(payload)), payload...)}
	}
	f.mu.Lock()
	f.seq++
	seq := uint32(f.seq)
	f.mu.Unlock()
	var out [][]byte
	for id := 0; len(payload) > 0 && id < fragMaxParts; id++ {
		n, typ := f.max, uint32(fragNotLast)
		if len(payload) <= n {
			n, typ = len(payload), fragLast
		}
		h := typ | seq<<2 | uint32(id)<<10
		if typ == fragLast {
			h |= uint32(f.max>>2) << 15
		}
		b := make([]byte, fragHdr, fragHdr+n)
		binary.BigEndian.PutUint32(b, h)
		out = append(out, append(b, payload[:n]...))
		payload = payload[n:]
	}
	if len(payload) > 0 { // more than 32 fragments: cannot be sent
		return nil
	}
	return out
}

// join takes one decrypted packet and returns the whole payload once it is
// complete (nil: not yet, or nothing to deliver).
func (f *fragmenter) join(b []byte, now time.Time) []byte {
	if len(b) < fragHdr {
		return nil
	}
	h := binary.BigEndian.Uint32(b)
	data := b[fragHdr:]
	switch h & 3 {
	case fragWhole:
		return data
	case fragTest:
		return nil
	}
	seq, id := byte(h>>2), int(h>>10&0x1f)
	size := len(data)
	if h&3 == fragLast {
		size = int(h>>15&0x3fff) << 2
	}
	if size <= 0 || size > 0xffff {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var p *fragPart
	kept := f.parts[:0]
	for _, q := range f.parts {
		if now.Sub(q.started) > fragTimeout {
			continue
		}
		kept = append(kept, q)
		if q.seq == seq {
			p = q
		}
	}
	f.parts = kept
	if p != nil && p.size != size { // the sender restarted the sequence
		p.got, p.last, p.end, p.size = 0, -1, 0, size
		p.started = now
	}
	if p == nil {
		if len(f.parts) >= fragBufs {
			f.parts = f.parts[1:]
		}
		p = &fragPart{seq: seq, size: size, last: -1, started: now}
		f.parts = append(f.parts, p)
	}
	off := id * size
	if need := off + len(data); need > len(p.buf) {
		if need > fragMaxParts*0x3fff<<2 {
			return nil
		}
		nb := make([]byte, need)
		copy(nb, p.buf)
		p.buf = nb
	}
	copy(p.buf[off:], data)
	p.got |= 1 << id
	if h&3 == fragLast {
		p.last, p.end = id, off+len(data)
	}
	if p.last < 0 || p.got != (uint32(1)<<(p.last+1))-1 {
		return nil
	}
	out := p.buf[:p.end]
	for i, q := range f.parts {
		if q == p {
			f.parts = append(f.parts[:i], f.parts[i+1:]...)
			break
		}
	}
	return out
}
