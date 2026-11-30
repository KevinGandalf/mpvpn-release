package uplink

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

// Two userspace WireGuard peers on localhost: TCP both ways and one ICMP echo.
// Skips when the process cannot open the UDP ports (no CAP_NET_BIND_SERVICE needed;
// high ports). fwmark is forced to 0 so the test does not need CAP_NET_ADMIN.
func TestUserspacePeerTCPAndPing(t *testing.T) {
	aPriv, aPub := mustWGKey(t)
	bPriv, bPub := mustWGKey(t)

	const (
		portA = 40121
		portB = 40122
	)
	confA := uapiConf(aPriv, bPub, "127.0.0.1:40122", "10.8.0.2/32", portA)
	confB := uapiConf(bPriv, aPub, "127.0.0.1:40121", "10.8.0.1/32", portB)

	a, err := NewWGUplink("a", confA, netip.MustParseAddr("10.8.0.1"), 1420, 1, false)
	if err != nil {
		t.Skipf("uplink a: %v", err)
	}
	defer a.Close()
	b, err := NewWGUplink("b", confB, netip.MustParseAddr("10.8.0.2"), 1420, 1, false)
	if err != nil {
		t.Skipf("uplink b: %v", err)
	}
	defer b.Close()

	ln, err := b.net.Load().ListenTCP(&net.TCPAddr{IP: net.ParseIP("10.8.0.2"), Port: 18080})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		defer c.Close()
		buf := make([]byte, 4)
		_, _ = io.ReadFull(c, buf)
		_, _ = c.Write([]byte("pong"))
		accepted <- buf
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	var conn net.Conn
	deadline := time.Now().Add(6 * time.Second)
	for {
		cctx, ccancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err = a.DialContext(cctx, "tcp", "10.8.0.2:18080")
		ccancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tcp dial: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if string(reply) != "pong" {
		t.Fatalf("tcp reply %q", reply)
	}
	got := <-accepted
	if string(got) != "ping" {
		t.Fatalf("server got %q", got)
	}

	echo := icmpEcho(0x1234, 1, []byte("mpvpn"))
	pctx, pcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer pcancel()
	icmpReply, err := a.Ping(pctx, netip.MustParseAddr("10.8.0.2"), echo)
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	if len(icmpReply) < 8 || icmpReply[0] != 0 {
		t.Fatalf("want icmp echo reply, got %x", icmpReply)
	}
	// Let both stacks go quiet before the deferred Close: wireguard-go's
	// netstack tun closes its packet channel while gVisor may still be
	// sending a FIN/ACK (an upstream race the race detector reports).
	conn.Close()
	ln.Close()
	time.Sleep(500 * time.Millisecond)
}

func uapiConf(priv, pub, endpoint, allowed string, listen int) string {
	return "fwmark=0\n" +
		"private_key=" + priv + "\n" +
		"listen_port=" + itoa(listen) + "\n" +
		"public_key=" + pub + "\n" +
		"endpoint=" + endpoint + "\n" +
		"allowed_ip=" + allowed + "\n" +
		"persistent_keepalive_interval=1\n"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func mustWGKey(t *testing.T) (privB64, pubB64 string) {
	t.Helper()
	var sk [32]byte
	if _, err := rand.Read(sk[:]); err != nil {
		t.Fatal(err)
	}
	sk[0] &= 248
	sk[31] &= 127
	sk[31] |= 64
	pk, err := curve25519.X25519(sk[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(sk[:]), base64.StdEncoding.EncodeToString(pk)
}

func icmpEcho(id, seq uint16, payload []byte) []byte {
	msg := make([]byte, 8+len(payload))
	msg[0] = 8
	msg[4] = byte(id >> 8)
	msg[5] = byte(id)
	msg[6] = byte(seq >> 8)
	msg[7] = byte(seq)
	copy(msg[8:], payload)
	c := icmpChecksum(msg)
	msg[2] = byte(c >> 8)
	msg[3] = byte(c)
	return msg
}

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}
