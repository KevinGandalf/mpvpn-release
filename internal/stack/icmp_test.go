package stack

import (
	"bytes"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestICMPMessageSkipsIPHeader(t *testing.T) {
	payload := []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		ReserveHeaderBytes: header.IPv4MinimumSize + header.ICMPv4MinimumSize,
		Payload:            buffer.MakeWithData(payload),
	})
	defer pkt.DecRef()

	icmp := header.ICMPv4(pkt.TransportHeader().Push(header.ICMPv4MinimumSize))
	icmp.SetType(header.ICMPv4Echo)
	icmp.SetCode(0)
	icmp.SetIdent(7)
	icmp.SetSequence(9)
	ip := header.IPv4(pkt.NetworkHeader().Push(header.IPv4MinimumSize))
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(header.IPv4MinimumSize + header.ICMPv4MinimumSize + len(payload)),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4([4]byte{10, 0, 0, 2}),
		DstAddr:     tcpip.AddrFrom4([4]byte{1, 1, 1, 1}),
	})

	whole := pkt.ToView()
	defer whole.Release()
	if len(whole.AsSlice()) == 0 || whole.AsSlice()[0]>>4 != 4 {
		t.Fatal("fixture must include the IPv4 header in ToView")
	}

	got := icmpMessage(pkt)
	if len(got) < header.ICMPv4MinimumSize {
		t.Fatalf("icmp message too short: %d", len(got))
	}
	if header.ICMPv4(got).Type() != header.ICMPv4Echo {
		t.Fatalf("type = %d, want echo", header.ICMPv4(got).Type())
	}
	if !bytes.Equal(got[header.ICMPv4MinimumSize:], payload) {
		t.Fatalf("payload = %x, want %x", got[header.ICMPv4MinimumSize:], payload)
	}
}

// The uplink's ping socket rewrites the echo identifier; the reply handed back
// to the client must carry the client's identifier and a valid checksum.
func TestRestoreEchoReplyV4(t *testing.T) {
	payload := []byte("mpvpn-ping")
	reply := make([]byte, header.ICMPv4MinimumSize+len(payload))
	h := header.ICMPv4(reply)
	h.SetType(header.ICMPv4EchoReply)
	h.SetIdent(0x9582) // identifier chosen by the uplink's ping socket
	h.SetSequence(7)
	copy(reply[header.ICMPv4MinimumSize:], payload)
	h.SetChecksum(^checksum.Checksum(reply, 0))

	if !restoreEchoReply(reply, 1, 0x1234, netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("10.10.0.1")) {
		t.Fatal("echo reply rejected")
	}
	if h.Ident() != 0x1234 || h.Sequence() != 7 {
		t.Fatalf("ident=%#x seq=%d", h.Ident(), h.Sequence())
	}
	if checksum.Checksum(reply, 0) != 0xffff {
		t.Fatal("checksum not valid after rewriting the identifier")
	}
}
