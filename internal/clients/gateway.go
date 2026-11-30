package clients

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// Which gateway does a device use? Two pings tell it apart:
//
//  1. an ordinary echo request from MPVPN's LAN address – the device answers
//     on the link (it is there and answers pings at all);
//  2. an echo request whose source is an address that is NOT in the LAN
//     (MPVPN's tunnel address). The device sends that answer to its default
//     gateway. Only if MPVPN is that gateway does the answer come back here.
//
// Answer to 2 → gateway MPVPN. Answer to 1 only → another gateway (the
// router). No answer → unknown (the device blocks pings). Traffic seen in
// the tunnel also means gateway MPVPN.

// Gateway values of a Client.
const (
	GatewayMPVPN  = "mpvpn"
	GatewayRouter = "router"
)

const (
	gwID        = 0x6d70 // "mp"
	seqOnLink   = 0x0000
	seqOffLink  = 0x8000
	gwWait      = 2 * time.Second
	gwFreshness = 30 * time.Minute // a probe result is used this long
)

// gatewayProbe returns per target: GatewayMPVPN, GatewayRouter or nothing.
// offlink is MPVPN's tunnel address (not in any LAN).
var gatewayProbe = func(ctx context.Context, targets []netip.Addr, offlink netip.Addr) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	if len(targets) == 0 || !offlink.Is4() {
		return out
	}
	rx, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return out
	}
	defer rx.Close()
	raw, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return out
	}
	defer syscall.Close(raw)
	_ = unix.SetsockoptInt(raw, unix.SOL_SOCKET, unix.SO_MARK, SocketMark)
	idx := map[uint16]netip.Addr{}
	for i, t := range targets {
		if i >= 0x7fff || ctx.Err() != nil {
			break
		}
		seq := uint16(i)
		idx[seq] = t
		// 1: on the link, from the LAN address (kernel picks it)
		m := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: gwID, Seq: int(seqOnLink | seq), Data: []byte("mpvpn-gw")}}
		if b, err := m.Marshal(nil); err == nil {
			_, _ = rx.WriteTo(b, &net.IPAddr{IP: t.AsSlice()})
		}
		// 2: from the tunnel address – answered via the device's gateway
		_ = sendRawEcho(raw, offlink, t, seqOffLink|seq)
		if i%16 == 15 {
			time.Sleep(4 * time.Millisecond)
		}
	}
	onLink := map[netip.Addr]bool{}
	deadline := time.Now().Add(gwWait)
	buf := make([]byte, 1500)
	for ctx.Err() == nil {
		_ = rx.SetReadDeadline(deadline)
		n, from, err := rx.ReadFrom(buf)
		if err != nil {
			break
		}
		m, err := icmp.ParseMessage(1, buf[:n])
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		e, ok := m.Body.(*icmp.Echo)
		if !ok || e.ID != gwID {
			continue
		}
		t, ok := idx[uint16(e.Seq)&0x7fff]
		if !ok || from == nil || from.String() != t.String() {
			continue
		}
		if e.Seq&seqOffLink != 0 {
			out[t] = GatewayMPVPN
		} else {
			onLink[t] = true
		}
	}
	for t := range onLink {
		if out[t] == "" {
			out[t] = GatewayRouter
		}
	}
	return out
}

// sendRawEcho sends an ICMP echo request with an explicit IPv4 source.
func sendRawEcho(fd int, src, dst netip.Addr, seq uint16) error {
	icmpMsg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: gwID, Seq: int(seq), Data: []byte("mpvpn-gw")}}
	body, err := icmpMsg.Marshal(nil)
	if err != nil {
		return err
	}
	h := make([]byte, 20)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(body)))
	binary.BigEndian.PutUint16(h[4:], uint16(os.Getpid()+int(seq)))
	h[8] = 64
	h[9] = 1 // ICMP
	s, d := src.As4(), dst.As4()
	copy(h[12:16], s[:])
	copy(h[16:20], d[:])
	binary.BigEndian.PutUint16(h[10:], checksum(h))
	sa := &syscall.SockaddrInet4{Addr: d}
	return syscall.Sendto(fd, append(h, body...), 0, sa)
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}
