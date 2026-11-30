package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	sscore "github.com/shadowsocks/go-shadowsocks2/core"
)

func TestParse(t *testing.T) {
	conf := `[Interface]
PrivateKey = x
[Peer]
PublicKey = y
[Transport]
Shadowsocks = ss://chacha20-ietf-poly1305:pw@203.0.113.7:8388
SOCKS5 = socks5://u:p@198.51.100.2:1080
SwitchAfter = 5
`
	c, err := Parse(conf)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Order, ","); got != "udp,shadowsocks,socks5" {
		t.Fatalf("default order %s", got)
	}
	if c.SwitchAfter != 5*time.Second || c.ProbeEvery != DefaultProbeEvery {
		t.Fatalf("timers %v %v", c.SwitchAfter, c.ProbeEvery)
	}
	if c.Shadowsocks.Method != "chacha20-ietf-poly1305" || c.Shadowsocks.Password != "pw" || c.Shadowsocks.Server != "203.0.113.7:8388" {
		t.Fatalf("ss %+v", c.Shadowsocks)
	}
	if c.SOCKS5.User != "u" || c.SOCKS5.Password != "p" {
		t.Fatalf("socks %+v", c.SOCKS5)
	}
	if c, _ := Parse("[Interface]\nPrivateKey = x\n"); c != nil {
		t.Fatal("no section must give nil")
	}
	bad := []string{
		"[Transport]\nOrder = udp, shadowsocks\n",         // no ss line
		"[Transport]\nOrder = udp, quic\n",                // unknown
		"[Transport]\nOrder = udp, udp\n",                 // twice
		"[Transport]\nShadowsocks = ss://rc4-md5:x@h:1\n", // stream cipher
		"[Transport]\nShadowsocks = ss://2022-blake3-aes-256-gcm:x@h:1\n",
		"[Transport]\nFoo = 1\n",
		"[Transport]\nSwitchAfter = 2h\n",
	}
	for _, b := range bad {
		if _, err := Parse(b); err == nil {
			t.Errorf("accepted %q", b)
		}
	}
}

func TestParseSIP002(t *testing.T) {
	// base64url("aes-256-gcm:secret") without padding
	c, err := ParseSSURL("ss://YWVzLTI1Ni1nY206c2VjcmV0@192.0.2.1:8388#tag")
	if err != nil {
		t.Fatal(err)
	}
	if c.Method != "aes-256-gcm" || c.Password != "secret" {
		t.Fatalf("%+v", c)
	}
	if _, err := ParseSSURL("ss://YWVzLTI1Ni1nY206c2VjcmV0@192.0.2.1:8388/?plugin=v2ray"); err == nil {
		t.Fatal("plugin accepted")
	}
}

// TestShadowsocksInterop: our client against go-shadowsocks2 (an independent
// implementation) as the server, for every supported cipher.
func TestShadowsocksInterop(t *testing.T) {
	for _, m := range []string{"chacha20-ietf-poly1305", "aes-256-gcm", "aes-128-gcm"} {
		t.Run(m, func(t *testing.T) {
			ciph, err := sscore.PickCipher(m, nil, "interop-pw")
			if err != nil {
				t.Fatal(err)
			}
			raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			srv := ciph.PacketConn(raw)
			defer srv.Close()
			peer := netip.MustParseAddrPort("192.0.2.55:51820")
			gotTarget := make(chan netip.AddrPort, 1)
			go func() {
				buf := make([]byte, 2048)
				for {
					n, from, err := srv.ReadFrom(buf)
					if err != nil {
						return
					}
					target, payload, err := splitSocksAddr(buf[:n])
					if err != nil {
						continue
					}
					select {
					case gotTarget <- target:
					default:
					}
					reply := appendSocksAddr(nil, target)
					reply = append(reply, []byte("echo:")...)
					reply = append(reply, payload...)
					_, _ = srv.WriteTo(reply, from)
				}
			}()
			p, err := OpenShadowsocks(Env{}, &SSConfig{Method: m, Password: "interop-pw", Server: raw.LocalAddr().String()}, peer)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if err := p.Send([]byte("wireguard datagram")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 2048)
			done := make(chan string, 1)
			go func() {
				n, err := p.Recv(buf)
				if err != nil {
					done <- "error: " + err.Error()
					return
				}
				done <- string(buf[:n])
			}()
			select {
			case got := <-done:
				if got != "echo:wireguard datagram" {
					t.Fatalf("got %q", got)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("no answer")
			}
			if tg := <-gotTarget; tg != peer {
				t.Fatalf("server saw target %v, want %v", tg, peer)
			}
		})
	}
}

// socksServer is a minimal SOCKS5 server with user/password and UDP
// ASSOCIATE that echoes every datagram back.
func socksServer(t *testing.T, user, pass string) (addr string, targets chan netip.AddrPort) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	targets = make(chan netip.AddrPort, 8)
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
				m := make([]byte, h[1])
				io.ReadFull(r, m)
				c.Write([]byte{5, 2})
				io.ReadFull(r, h)
				u := make([]byte, h[1])
				io.ReadFull(r, u)
				pl := make([]byte, 1)
				io.ReadFull(r, pl)
				p := make([]byte, pl[0])
				io.ReadFull(r, p)
				if string(u) != user || string(p) != pass {
					c.Write([]byte{1, 1})
					return
				}
				c.Write([]byte{1, 0})
				req := make([]byte, 10)
				if _, err := io.ReadFull(r, req); err != nil || req[1] != 3 {
					return
				}
				pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					return
				}
				defer pc.Close()
				port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
				rep := []byte{5, 0, 0, 1, 0, 0, 0, 0} // BND.ADDR 0.0.0.0: use the proxy's address
				rep = binary.BigEndian.AppendUint16(rep, port)
				c.Write(rep)
				go func() {
					buf := make([]byte, 2048)
					for {
						n, from, err := pc.ReadFrom(buf)
						if err != nil {
							return
						}
						target, payload, err := splitSocksAddr(buf[3:n])
						if err != nil {
							continue
						}
						targets <- target
						out := append([]byte{0, 0, 0}, appendSocksAddr(nil, target)...)
						out = append(out, []byte("echo:")...)
						out = append(out, payload...)
						pc.WriteTo(out, from)
					}
				}()
				io.Copy(io.Discard, r) // association lives until the TCP connection ends
			}(c)
		}
	}()
	return ln.Addr().String(), targets
}

func TestSOCKS5UDPAssociate(t *testing.T) {
	addr, targets := socksServer(t, "alice", "s3cret")
	peer := netip.MustParseAddrPort("192.0.2.66:51820")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := OpenSOCKS5(ctx, Env{}, &SOCKS5Config{Server: addr, User: "alice", Password: "wrong"}, peer); err == nil {
		t.Fatal("wrong password accepted")
	}
	p, err := OpenSOCKS5(ctx, Env{}, &SOCKS5Config{Server: addr, User: "alice", Password: "s3cret"}, peer)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Send([]byte("dgram")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	done := make(chan string, 1)
	go func() {
		n, err := p.Recv(buf)
		if err != nil {
			done <- err.Error()
			return
		}
		done <- string(buf[:n])
	}()
	select {
	case got := <-done:
		if got != "echo:dgram" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no answer")
	}
	if tg := <-targets; tg != peer {
		t.Fatalf("proxy saw %v", tg)
	}
}

func TestSocksAddrRoundTrip(t *testing.T) {
	for _, s := range []string{"1.2.3.4:5", "[2001:db8::1]:51820"} {
		ap := netip.MustParseAddrPort(s)
		got, rest, err := splitSocksAddr(append(appendSocksAddr(nil, ap), 'x'))
		if err != nil || got != ap || string(rest) != "x" {
			t.Fatalf("%s: %v %v %q", s, got, err, rest)
		}
	}
	if _, _, err := splitSocksAddr([]byte{1, 2}); err == nil {
		t.Fatal("short address accepted")
	}
}
