// Package hy2 is a Hysteria2-compatible server: the road-warrior access hidden
// as HTTP/3 (QUIC on UDP 443) with a real certificate. A client authenticates
// with an HTTP/3 request; everyone else – a browser, a scanner, an active
// probe – gets an ordinary website (the masquerade). After the login, TCP
// connections ride on QUIC streams and UDP on QUIC datagrams; the box opens
// them itself, so they leave through the MPVPN tunnel and its uplinks.
//
// Compatible clients: the official Hysteria app, sing-box (iOS, Android,
// desktop), Shadowrocket, Stash, Hiddify, v2rayNG/NekoBox and others that
// speak Hysteria 2. Protocol: https://v2.hysteria.network/docs/developers/Protocol/
package hy2

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
)

const (
	frameTCPRequest = 0x401
	statusAuthOK    = 233
	maxAddrLen      = 2048
	maxPaddingLen   = 4096
	maxMessageLen   = 2048
)

// QUIC variable-length integers (RFC 9000, 16).
func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b, byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func readVarint(r io.ByteReader) (uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	n := 1 << (first >> 6)
	v := uint64(first & 0x3f)
	for i := 1; i < n; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v = v<<8 | uint64(b)
	}
	return v, nil
}

// readBytes reads a varint length and that many bytes (at most max).
func readBytes(r *bufio.Reader, max uint64) ([]byte, error) {
	n, err := readVarint(r)
	if err != nil {
		return nil, err
	}
	if n > max {
		return nil, fmt.Errorf("field of %d bytes exceeds %d", n, max)
	}
	b := make([]byte, n)
	_, err = io.ReadFull(r, b)
	return b, err
}

// readTCPRequest reads the request after the frame type: address and padding.
func readTCPRequest(r *bufio.Reader) (string, error) {
	addr, err := readBytes(r, maxAddrLen)
	if err != nil {
		return "", err
	}
	if _, err := readBytes(r, maxPaddingLen); err != nil {
		return "", err
	}
	return string(addr), nil
}

// tcpResponse is the server's answer to a TCP request.
func tcpResponse(ok bool, msg string) []byte {
	b := []byte{1}
	if ok {
		b[0] = 0
	}
	if len(msg) > maxMessageLen {
		msg = msg[:maxMessageLen]
	}
	b = appendVarint(b, uint64(len(msg)))
	b = append(b, msg...)
	pad := padding(0, 64)
	b = appendVarint(b, uint64(len(pad)))
	return append(b, pad...)
}

// tcpRequest is what a client sends (used by the tests).
func tcpRequest(addr string) []byte {
	b := appendVarint(nil, frameTCPRequest)
	b = appendVarint(b, uint64(len(addr)))
	b = append(b, addr...)
	pad := padding(0, 64)
	b = appendVarint(b, uint64(len(pad)))
	return append(b, pad...)
}

const padChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// padding returns min..max random characters (for headers and frames).
func padding(min, max int) []byte {
	n := min
	if max > min {
		if r, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1))); err == nil {
			n += int(r.Int64())
		}
	}
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = padChars[int(b[i])%len(padChars)]
	}
	return b
}

// udpMsg is one UDP datagram (or fragment) on the QUIC connection.
type udpMsg struct {
	Session uint32
	Packet  uint16
	FragID  uint8
	FragN   uint8
	Addr    string
	Data    []byte
}

func (m udpMsg) headerLen() int {
	return 4 + 2 + 1 + 1 + len(appendVarint(nil, uint64(len(m.Addr)))) + len(m.Addr)
}

func (m udpMsg) encode() []byte {
	b := make([]byte, 8, m.headerLen()+len(m.Data))
	binary.BigEndian.PutUint32(b, m.Session)
	binary.BigEndian.PutUint16(b[4:], m.Packet)
	b[6], b[7] = m.FragID, m.FragN
	b = appendVarint(b, uint64(len(m.Addr)))
	b = append(b, m.Addr...)
	return append(b, m.Data...)
}

var errShortUDP = errors.New("short UDP message")

func parseUDP(b []byte) (udpMsg, error) {
	if len(b) < 9 {
		return udpMsg{}, errShortUDP
	}
	m := udpMsg{Session: binary.BigEndian.Uint32(b), Packet: binary.BigEndian.Uint16(b[4:]), FragID: b[6], FragN: b[7]}
	r := &sliceReader{b: b[8:]}
	n, err := readVarint(r)
	if err != nil || n > maxAddrLen || int(n) > len(r.b) {
		return udpMsg{}, errShortUDP
	}
	m.Addr = string(r.b[:n])
	m.Data = r.b[n:]
	if m.FragN == 0 || m.FragID >= m.FragN {
		return udpMsg{}, errors.New("bad UDP fragment")
	}
	return m, nil
}

type sliceReader struct{ b []byte }

func (s *sliceReader) ReadByte() (byte, error) {
	if len(s.b) == 0 {
		return 0, io.EOF
	}
	c := s.b[0]
	s.b = s.b[1:]
	return c, nil
}

// fragment splits a message so every part fits into max bytes.
func fragment(m udpMsg, max int) []udpMsg {
	room := max - m.headerLen()
	if room <= 0 {
		return nil
	}
	if len(m.Data) <= room {
		m.FragID, m.FragN = 0, 1
		return []udpMsg{m}
	}
	n := (len(m.Data) + room - 1) / room
	if n > 255 {
		return nil
	}
	out := make([]udpMsg, 0, n)
	for i := 0; i < n; i++ {
		p := m
		end := min((i+1)*room, len(m.Data))
		p.Data, p.FragID, p.FragN = m.Data[i*room:end], uint8(i), uint8(n)
		out = append(out, p)
	}
	return out
}

// defrag reassembles fragmented datagrams of one session; only the newest
// packet is kept (like the reference implementation).
type defrag struct {
	pkt   uint16
	parts [][]byte
	got   int
	size  int
}

func (d *defrag) feed(m udpMsg) ([]byte, bool) {
	if m.FragN == 1 {
		return m.Data, true
	}
	if d.parts == nil || m.Packet != d.pkt || len(d.parts) != int(m.FragN) {
		d.pkt, d.parts, d.got, d.size = m.Packet, make([][]byte, m.FragN), 0, 0
	}
	if d.parts[m.FragID] == nil {
		d.parts[m.FragID] = append([]byte(nil), m.Data...)
		d.got++
		d.size += len(m.Data)
	}
	if d.got < len(d.parts) {
		return nil, false
	}
	out := make([]byte, 0, d.size)
	for _, p := range d.parts {
		out = append(out, p...)
	}
	d.parts = nil
	return out, true
}
