package tgproxy

import (
	"encoding/binary"
	"errors"
)

// Shared frames of Telegram's WEB proxy protocol v1
// (github.com/telegramdesktop/tproxy-server, PROTOCOL.md):
//
//	type:u8 | stream:u24 | length:u32 | payload (big-endian)
const (
	fOpen    = 0x01
	fData    = 0x02
	fClose   = 0x03
	fWindow  = 0x04
	fPong    = 0x06
	fHello   = 0x10
	fWelcome = 0x11

	frameHeader = 8
	maxPayload  = 1 << 20
	maxFrames   = 4096    // per body
	maxBody     = 2 << 20 // of one request
	dataChunk   = 64 << 10
	window      = 4 << 20 // credit of a new stream, each direction
)

type frame struct {
	typ     byte
	stream  uint32
	payload []byte
}

var errFrame = errors.New("bad frame")

func appendFrame(b []byte, typ byte, stream uint32, payload []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(typ)<<24|stream&0xffffff)
	b = binary.BigEndian.AppendUint32(b, uint32(len(payload)))
	return append(b, payload...)
}

// parseFrames splits a body into complete frames a client may send; the
// payloads point into b.
func parseFrames(b []byte) ([]frame, error) {
	var out []frame
	for len(b) > 0 {
		if len(b) < frameHeader || len(out) >= maxFrames {
			return nil, errFrame
		}
		head := binary.BigEndian.Uint32(b)
		n := binary.BigEndian.Uint32(b[4:])
		if n > maxPayload || uint64(len(b)) < frameHeader+uint64(n) {
			return nil, errFrame
		}
		f := frame{byte(head >> 24), head & 0xffffff, b[frameHeader : frameHeader+n]}
		ok := false
		switch f.typ {
		case fOpen, fClose:
			ok = f.stream != 0 && n == 0
		case fData:
			ok = f.stream != 0 && n > 0
		case fWindow:
			ok = f.stream != 0 && n == 4 && binary.BigEndian.Uint32(f.payload) != 0
		case fPong:
			ok = f.stream == 0 && n <= 64
		case fHello:
			ok = f.stream == 0 && n == 1 && f.payload[0] == 1
		}
		if !ok {
			return nil, errFrame
		}
		out = append(out, f)
		b = b[frameHeader+n:]
	}
	return out, nil
}
