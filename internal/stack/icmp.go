package stack

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// maxInflightPings caps concurrent ICMP echo requests forwarded to uplinks.
const maxInflightPings = 256

var pingSlots = make(chan struct{}, maxInflightPings)

func (i *Ingress) handleICMP4(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	return i.forwardICMP(id, pkt, 1)
}

func (i *Ingress) handleICMP6(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	return i.forwardICMP(id, pkt, 58)
}

func (i *Ingress) forwardICMP(id stack.TransportEndpointID, pkt *stack.PacketBuffer, proto uint8) bool {
	dst := addrFromTCPIP(id.LocalAddress)
	src := addrFromTCPIP(id.RemoteAddress)
	if i.local.IsValid() && i.local.Addr() == dst {
		return false
	}
	echo := icmpMessage(pkt)
	if len(echo) < 8 {
		return true
	}
	if proto == 1 && header.ICMPv4(echo).Type() != header.ICMPv4Echo {
		return true
	}
	if proto == 58 && header.ICMPv6(echo).Type() != header.ICMPv6EchoRequest {
		return true
	}
	var ident uint16
	if proto == 1 {
		ident = header.ICMPv4(echo).Ident()
	} else {
		ident = header.ICMPv6(echo).Ident()
	}
	flow := uplink.FlowKey{Src: src, Dst: dst, Proto: proto}
	up := i.pick(flow)
	if up == nil {
		return true
	}
	p, ok := up.(uplink.Pinger)
	if !ok {
		return true
	}
	// Bound in-flight echoes: each holds a goroutine and a ping socket for up
	// to 5s, so an unbounded ping flood would exhaust memory.
	select {
	case pingSlots <- struct{}{}:
	default:
		return true // over the limit: drop, like a busy router would
	}
	go func() {
		defer func() { <-pingSlots }()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		reply, err := p.Ping(ctx, dst, echo)
		if err != nil {
			slog.Debug("icmp: ping failed", "dst", dst, "error", err)
			return
		}
		if !restoreEchoReply(reply, proto, ident, src, dst) {
			return
		}
		i.injectICMPReply(src, dst, proto, reply)
	}()
	return true
}

// restoreEchoReply puts the client's echo identifier back into a reply and fixes
// the checksum. The uplink's ping socket replaces the identifier with its own,
// so without this the client's ping never matches the reply and reports 100%
// loss. ICMPv6 is recomputed in full because its checksum covers the IP
// addresses, which differ between the tunnel and the TUN side.
func restoreEchoReply(reply []byte, proto uint8, ident uint16, client, remote netip.Addr) bool {
	if len(reply) < header.ICMPv4MinimumSize {
		return false
	}
	if proto == 1 {
		h := header.ICMPv4(reply)
		if h.Type() != header.ICMPv4EchoReply {
			return false
		}
		h.SetIdentWithChecksumUpdate(ident)
		return true
	}
	h := header.ICMPv6(reply)
	if len(reply) < header.ICMPv6EchoMinimumSize || h.Type() != header.ICMPv6EchoReply || !client.Is6() || !remote.Is6() {
		return false
	}
	h.SetIdent(ident)
	payload := reply[header.ICMPv6EchoMinimumSize:]
	h.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header:      h[:header.ICMPv6EchoMinimumSize],
		Src:         tcpip.AddrFrom16(remote.As16()),
		Dst:         tcpip.AddrFrom16(client.As16()),
		PayloadCsum: checksum.Checksum(payload, 0),
		PayloadLen:  len(payload),
	}))
	return true
}

// icmpMessage returns the ICMP header plus payload.
// PacketBuffer.ToView includes the IPv4/IPv6 header, which made the echo-type
// check fail and dropped every ping.
func icmpMessage(pkt *stack.PacketBuffer) []byte {
	if pkt == nil {
		return nil
	}
	hdr := pkt.TransportHeader().Slice()
	payload := append([]byte(nil), pkt.Data().AsRange().ToSlice()...)
	if len(hdr) == 0 && len(payload) == 0 {
		return nil
	}
	out := make([]byte, 0, len(hdr)+len(payload))
	out = append(out, hdr...)
	out = append(out, payload...)
	return out
}

func (i *Ingress) injectICMPReply(client, remote netip.Addr, proto uint8, icmpPayload []byte) {
	var netProto tcpip.NetworkProtocolNumber
	var ip []byte
	if proto == 1 && client.Is4() && remote.Is4() {
		netProto = header.IPv4ProtocolNumber
		ip = make([]byte, header.IPv4MinimumSize+len(icmpPayload))
		h := header.IPv4(ip)
		h.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(ip)),
			TTL:         64,
			Protocol:    uint8(header.ICMPv4ProtocolNumber),
			SrcAddr:     tcpip.AddrFrom4(remote.As4()),
			DstAddr:     tcpip.AddrFrom4(client.As4()),
		})
		h.SetChecksum(^h.CalculateChecksum())
		copy(ip[header.IPv4MinimumSize:], icmpPayload)
	} else if proto == 58 && client.Is6() && remote.Is6() {
		netProto = header.IPv6ProtocolNumber
		ip = make([]byte, header.IPv6MinimumSize+len(icmpPayload))
		h := header.IPv6(ip)
		h.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(len(icmpPayload)),
			TransportProtocol: header.ICMPv6ProtocolNumber,
			HopLimit:          64,
			SrcAddr:           tcpip.AddrFrom16(remote.As16()),
			DstAddr:           tcpip.AddrFrom16(client.As16()),
		})
		copy(ip[header.IPv6MinimumSize:], icmpPayload)
	} else {
		return
	}
	if err := i.stack.WriteRawPacket(1, netProto, buffer.MakeWithData(ip)); err != nil {
		slog.Debug("icmp: inject reply failed", "error", err)
	}
}
