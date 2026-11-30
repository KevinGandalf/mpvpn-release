package uplink

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/transport"
	sscore "github.com/shadowsocks/go-shadowsocks2/core"
)

// AmneziaWG parameters shared by both ends of the tests.
const awgParams = "Jc = 3\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 18\nH1 = 1020325451\nH2 = 3288052141\nH3 = 1766607858\nH4 = 2164071854\n"

// tcpHello serves msg on ip:port inside the uplink's network stack.
func tcpHello(t *testing.T, u *WGUplink, ip string, port int, msg string) {
	t.Helper()
	ln, err := u.net.Load().ListenTCP(&net.TCPAddr{IP: net.ParseIP(ip), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte(msg))
			c.Close()
		}
	}()
}

// dialHello connects through the uplink until msg arrives or the deadline.
func dialHello(t *testing.T, u *WGUplink, addr, msg string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		c, err := u.DialContext(ctx, "tcp", addr)
		cancel()
		if err == nil {
			b, _ := io.ReadAll(c)
			c.Close()
			if string(b) != msg {
				t.Fatalf("got %q", b)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no connection through the tunnel: %v (status %v)", err, u.Status())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// udpSniffer forwards datagrams between one client and dst and records the
// client's datagrams as they look on the wire.
type udpSniffer struct {
	mu   sync.Mutex
	seen [][]byte
}

func (s *udpSniffer) start(t *testing.T, listen, dst string) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	up, err := net.Dial("udp4", dst)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	var client net.Addr
	var cmu sync.Mutex
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			cmu.Lock()
			c := client
			cmu.Unlock()
			if c != nil {
				pc.WriteTo(buf[:n], c)
			}
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			cmu.Lock()
			client = from
			cmu.Unlock()
			s.mu.Lock()
			s.seen = append(s.seen, append([]byte(nil), buf[:n]...))
			s.mu.Unlock()
			up.Write(buf[:n])
		}
	}()
}

func awgConf(priv, addr string, listen int, peerPub, allowed, endpoint, extra string) string {
	c := "[Interface]\nPrivateKey = " + priv + "\nAddress = " + addr + "\nListenPort = " + strconv.Itoa(listen) + "\n" + awgParams +
		"\n[Peer]\nPublicKey = " + peerPub + "\nAllowedIPs = " + allowed + "\n"
	if endpoint != "" {
		c += "Endpoint = " + endpoint + "\nPersistentKeepalive = 1\n"
	}
	return c + extra
}

// TestAmneziaWGEndToEnd: an AmneziaWG uplink talks to an AmneziaWG peer, and
// nothing on the wire looks like a WireGuard handshake.
func TestAmneziaWGEndToEnd(t *testing.T) {
	srvPort, cliPort, sniffPort := 40211, 40212, 40213
	aPriv, aPub := mustWGKey(t)
	bPriv, bPub := mustWGKey(t)
	server, err := NewWGUplink("awg-srv", awgConf(bPriv, "10.9.1.2/32", srvPort, aPub, "10.9.1.1/32", "", ""), netip.MustParseAddr("10.9.1.2"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	tcpHello(t, server, "10.9.1.2", 18091, "hello awg")
	var sn udpSniffer
	sn.start(t, "127.0.0.1:"+strconv.Itoa(sniffPort), "127.0.0.1:"+strconv.Itoa(srvPort))

	client, err := NewWGUplink("awg-cli", awgConf(aPriv, "10.9.1.1/32", cliPort, bPub, "10.9.1.2/32", "127.0.0.1:"+strconv.Itoa(sniffPort), ""), netip.MustParseAddr("10.9.1.1"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	dialHello(t, client, "10.9.1.2:18091", "hello awg", 15*time.Second)

	if st := client.Status(); st["type"] != "amneziawg" {
		t.Fatalf("type %v", st["type"])
	}
	if age, _ := client.Status()["handshake_age_s"].(int); age < 0 {
		t.Fatalf("handshake_age_s %v after a working connection", age)
	}
	sn.mu.Lock()
	defer sn.mu.Unlock()
	inits, junk := 0, 0
	isInit := awgInit("s1=15\nh1=1020325451\n")
	for _, p := range sn.seen {
		if wgInit(p) {
			t.Fatal("a plain WireGuard handshake initiation went over the wire")
		}
		if len(p) >= 4 && binary.LittleEndian.Uint32(p) == 4 {
			t.Fatal("a plain WireGuard data message went over the wire")
		}
		if isInit(p) {
			inits++
		}
		if len(p) >= 40 && len(p) <= 70 && !isInit(p) {
			junk++
		}
	}
	if inits == 0 {
		t.Fatalf("no AmneziaWG initiation (S1 + H1) seen in %d datagrams", len(sn.seen))
	}
	if junk == 0 {
		t.Fatal("no junk datagrams (Jmin..Jmax) seen")
	}
}

// TestAmneziaWGMismatch: different H1 on the two ends: no tunnel.
func TestAmneziaWGMismatch(t *testing.T) {
	srvPort, cliPort := 40221, 40222
	aPriv, aPub := mustWGKey(t)
	bPriv, bPub := mustWGKey(t)
	server, err := NewWGUplink("awg-srv2", awgConf(bPriv, "10.9.2.2/32", srvPort, aPub, "10.9.2.1/32", "", ""), netip.MustParseAddr("10.9.2.2"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	cliConf := "[Interface]\nPrivateKey = " + aPriv + "\nAddress = 10.9.2.1/32\nListenPort = " + strconv.Itoa(cliPort) +
		"\nJc = 3\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 18\nH1 = 11\nH2 = 12\nH3 = 13\nH4 = 14\n" +
		"[Peer]\nPublicKey = " + bPub + "\nAllowedIPs = 10.9.2.2/32\nEndpoint = 127.0.0.1:" + strconv.Itoa(srvPort) + "\nPersistentKeepalive = 1\n"
	client, err := NewWGUplink("awg-cli2", cliConf, netip.MustParseAddr("10.9.2.1"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	time.Sleep(3 * time.Second)
	if !client.LastHandshake().IsZero() {
		t.Fatal("handshake with mismatching AmneziaWG headers")
	}
}

// ssForwarder is a Shadowsocks server (go-shadowsocks2) that sends every
// datagram to dst, whatever target the client asked for.
func ssForwarder(t *testing.T, method, pass, dst string) string {
	t.Helper()
	ciph, err := sscore.PickCipher(method, nil, pass)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := ciph.PacketConn(raw)
	t.Cleanup(func() { srv.Close() })
	up, err := net.Dial("udp4", dst)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	var mu sync.Mutex
	var client net.Addr
	var target []byte
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			mu.Lock()
			c, tg := client, target
			mu.Unlock()
			if c != nil {
				srv.WriteTo(append(append([]byte(nil), tg...), buf[:n]...), c)
			}
		}
	}()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := srv.ReadFrom(buf)
			if err != nil || n < 7 || buf[0] != 1 {
				if err != nil {
					return
				}
				continue
			}
			mu.Lock()
			client, target = from, append([]byte(nil), buf[:7]...)
			mu.Unlock()
			up.Write(buf[7:n])
		}
	}()
	return raw.LocalAddr().String()
}

// socksForwarder is a SOCKS5 proxy without authentication whose UDP
// association sends every datagram to dst.
func socksForwarder(t *testing.T, dst string) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				h := make([]byte, 2)
				if _, err := io.ReadFull(r, h); err != nil {
					return
				}
				io.ReadFull(r, make([]byte, h[1]))
				c.Write([]byte{5, 0})
				if _, err := io.ReadFull(r, make([]byte, 10)); err != nil {
					return
				}
				pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					return
				}
				defer pc.Close()
				up, err := net.Dial("udp4", dst)
				if err != nil {
					return
				}
				defer up.Close()
				rep := []byte{5, 0, 0, 1, 127, 0, 0, 1}
				c.Write(binary.BigEndian.AppendUint16(rep, uint16(pc.LocalAddr().(*net.UDPAddr).Port)))
				var mu sync.Mutex
				var client net.Addr
				var hdr []byte
				go func() {
					buf := make([]byte, 2048)
					for {
						n, err := up.Read(buf)
						if err != nil {
							return
						}
						mu.Lock()
						cl, hd := client, hdr
						mu.Unlock()
						if cl != nil {
							pc.WriteTo(append(append([]byte(nil), hd...), buf[:n]...), cl)
						}
					}
				}()
				go func() {
					buf := make([]byte, 2048)
					for {
						n, from, err := pc.ReadFrom(buf)
						if err != nil {
							return
						}
						if n < 10 || buf[3] != 1 {
							continue
						}
						mu.Lock()
						client, hdr = from, append([]byte(nil), buf[:10]...)
						mu.Unlock()
						up.Write(buf[10:n])
					}
				}()
				io.Copy(io.Discard, r)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// TestTransportFallback: UDP to the peer is dead; the uplink falls back to
// Shadowsocks (plain WireGuard) or SOCKS5 (AmneziaWG through the adapter) and
// reports the transport it uses.
func TestTransportFallback(t *testing.T) {
	cases := []struct {
		name, want string
		amnezia    bool
		base       int
	}{
		{"wireguard-shadowsocks", transport.Shadowsocks, false, 40230},
		{"amneziawg-socks5", transport.SOCKS5, true, 40240},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srvPort, cliPort, deadPort := tc.base+1, tc.base+2, tc.base+9
			aPriv, aPub := mustWGKey(t)
			bPriv, bPub := mustWGKey(t)
			params := ""
			if tc.amnezia {
				params = awgParams
			}
			srvConf := "[Interface]\nPrivateKey = " + bPriv + "\nAddress = 10.9.3.2/32\nListenPort = " + strconv.Itoa(srvPort) + "\n" + params +
				"[Peer]\nPublicKey = " + aPub + "\nAllowedIPs = 10.9.3.1/32\n"
			server, err := NewWGUplink("srv", srvConf, netip.MustParseAddr("10.9.3.2"), 1420, 1, false)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			tcpHello(t, server, "10.9.3.2", 18093, "hello fallback")
			dst := "127.0.0.1:" + strconv.Itoa(srvPort)
			var section string
			if tc.want == transport.Shadowsocks {
				section = "[Transport]\nShadowsocks = ss://chacha20-ietf-poly1305:pw@" + ssForwarder(t, "chacha20-ietf-poly1305", "pw", dst) + "\nSwitchAfter = 2\n"
			} else {
				section = "[Transport]\nOrder = udp, socks5\nSOCKS5 = socks5://" + socksForwarder(t, dst) + "\nSwitchAfter = 2\n"
			}
			cliConf := "[Interface]\nPrivateKey = " + aPriv + "\nAddress = 10.9.3.1/32\nListenPort = " + strconv.Itoa(cliPort) + "\n" + params +
				"[Peer]\nPublicKey = " + bPub + "\nAllowedIPs = 10.9.3.2/32\nEndpoint = 127.0.0.1:" + strconv.Itoa(deadPort) +
				"\nPersistentKeepalive = 1\n" + section
			client, err := NewWGUplink("cli", cliConf, netip.MustParseAddr("10.9.3.1"), 1420, 1, false)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			dialHello(t, client, "10.9.3.2:18093", "hello fallback", 30*time.Second)
			st := client.Status()
			if st["transport"] != tc.want {
				t.Fatalf("transport %v, want %s", st["transport"], tc.want)
			}
			if n, _ := st["transport_switches"].(int); n < 1 {
				t.Fatalf("transport_switches %v", st["transport_switches"])
			}
		})
	}
}

func TestChainBindSwitchBack(t *testing.T) {
	cfg := &transport.Config{Order: []string{"udp", "shadowsocks", "socks5"}, SwitchAfter: time.Second, ProbeEvery: time.Second}
	b := newChainBind("t", cfg, wgInit)
	b.setCur(2, "test")
	b.answered(2)
	if b.Transport() != "socks5" {
		t.Fatal("answer on the current transport must not switch")
	}
	b.answered(0)
	if b.Transport() != "udp" || b.Switches() != 2 {
		t.Fatalf("transport %s, switches %d", b.Transport(), b.Switches())
	}
	b.answered(1) // a late answer from a lower-priority transport: stay
	if b.Transport() != "udp" {
		t.Fatal("switched away from the preferred transport")
	}
}

func TestUAPILastHandshake(t *testing.T) {
	raw := "private_key=00\npublic_key=aa\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\npublic_key=bb\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\n"
	if got := uapiLastHandshake(raw); !got.Equal(time.Unix(1700000000, 5)) {
		t.Fatalf("got %v", got)
	}
	if !uapiLastHandshake("public_key=aa\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n").IsZero() {
		t.Fatal("no handshake must be zero")
	}
}

func TestAWGInit(t *testing.T) {
	f := awgInit("jc=3\ns1=2\nh1=100-200\n")
	p := make([]byte, 150)
	binary.LittleEndian.PutUint32(p[2:], 150)
	if !f(p) {
		t.Fatal("initiation not recognised")
	}
	binary.LittleEndian.PutUint32(p[2:], 201)
	if f(p) || f(p[:148]) {
		t.Fatal("false positive")
	}
}
