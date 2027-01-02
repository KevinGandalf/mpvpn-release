//go:build ignore

// Helper of tests/telegram-e2e.sh: a stand-in for Telegram, two VPN providers
// (SOCKS5) and a phone with WireGuard. The MTProto part is written on its own
// and shares no code with internal/tgproxy.
//
//	tool world                        Telegram's servers, providers A (1081) and B (1082)
//	tool socks HOST:PORT TARGET       one message through the proxy
//	tool wg FILE HOST:PORT TARGET     the same from inside the WireGuard tunnel
//	tool wgtcp FILE HOST:PORT         plain connect from inside the tunnel
package main

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func die(a ...any) { fmt.Println(a...); os.Exit(1) }

func ctr(key, iv []byte) cipher.Stream {
	b, err := aes.NewCipher(key)
	if err != nil {
		die(err)
	}
	return cipher.NewCTR(b, iv)
}

func reversed(b []byte) []byte {
	o := make([]byte, len(b))
	for i := range b {
		o[len(b)-1-i] = b[i]
	}
	return o
}

// dc answers the first message with: way, data centre, message.
func dc(c net.Conn) {
	defer c.Close()
	h := make([]byte, 64)
	if _, err := io.ReadFull(c, h); err != nil {
		return
	}
	rev := reversed(h[8:56])
	in, out := ctr(h[8:40], h[40:56]), ctr(rev[:32], rev[32:48])
	p := make([]byte, 64)
	in.XORKeyStream(p, h)
	host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	way := map[string]string{"10.201.0.1": "A", "10.202.0.1": "B"}[host]
	if way == "" {
		way = "LEAK-" + host
	}
	hello := fmt.Sprintf("%s %x %d ", way, p[56:60], int16(binary.LittleEndian.Uint16(p[60:])))
	b := make([]byte, 64<<10)
	for {
		n, err := c.Read(b)
		if err != nil {
			return
		}
		in.XORKeyStream(b[:n], b[:n])
		o := append([]byte(hello), b[:n]...)
		hello = ""
		out.XORKeyStream(o, o)
		if _, err := c.Write(o); err != nil {
			return
		}
	}
}

func listen(addr string, f func(net.Conn)) {
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		die(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			die(err)
		}
		go f(c)
	}
}

// provider is a minimal SOCKS5 server that leaves from src.
func provider(src string) func(net.Conn) {
	return func(c net.Conn) {
		defer c.Close()
		b := make([]byte, 262)
		if _, err := io.ReadFull(c, b[:2]); err != nil {
			return
		}
		_, _ = io.ReadFull(c, b[:b[1]])
		_, _ = c.Write([]byte{5, 0})
		if _, err := io.ReadFull(c, b[:10]); err != nil || b[1] != 1 || b[3] != 1 {
			return
		}
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 5 * time.Second}
		u, err := d.Dial("tcp4", fmt.Sprintf("%s:%d", net.IP(b[4:8]), binary.BigEndian.Uint16(b[8:10])))
		if err != nil {
			return
		}
		defer u.Close()
		_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go func() { _, _ = io.Copy(u, c); u.Close() }()
		_, _ = io.Copy(c, u)
	}
}

func message(c net.Conn, target string) {
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	t := netip.MustParseAddrPort(target)
	_, _ = c.Write([]byte{5, 1, 0})
	b := make([]byte, 10)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		die("no proxy")
	}
	_, _ = c.Write(binary.BigEndian.AppendUint16(append([]byte{5, 1, 0, 1}, t.Addr().AsSlice()...), t.Port()))
	if _, err := io.ReadFull(c, b); err != nil {
		die("no answer")
	}
	if b[1] != 0 {
		die("refused", b[1])
	}
	h := make([]byte, 64)
	_, _ = rand.Read(h)
	h[0] = 1
	copy(h[56:], []byte{0xee, 0xee, 0xee, 0xee, 2, 0})
	rev := reversed(h[8:56])
	out, in := ctr(h[8:40], h[40:56]), ctr(rev[:32], rev[32:48])
	e := make([]byte, 64)
	out.XORKeyStream(e, h)
	copy(h[56:], e[56:])
	m := []byte("hello")
	out.XORKeyStream(m, m)
	_, _ = c.Write(append(h, m...))
	r := make([]byte, 100)
	n, err := c.Read(r)
	if err != nil {
		die("no message")
	}
	in.XORKeyStream(r[:n], r[:n])
	fmt.Println(string(r[:n]))
}

func wg(file string) *netstack.Net {
	f, err := os.Open(file)
	if err != nil {
		die(err)
	}
	v := map[string]string{}
	for s := bufio.NewScanner(f); s.Scan(); {
		if k, x, ok := strings.Cut(s.Text(), " = "); ok {
			v[k] = x
		}
	}
	key := func(k string) string {
		b, err := base64.StdEncoding.DecodeString(v[k])
		if err != nil || len(b) != 32 {
			die("bad", k)
		}
		return hex.EncodeToString(b)
	}
	tun, tn, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParsePrefix(v["Address"]).Addr()}, nil, 1280)
	if err != nil {
		die(err)
	}
	d := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, ""))
	cfg := "private_key=" + key("PrivateKey") + "\npublic_key=" + key("PublicKey") + "\npreshared_key=" + key("PresharedKey") + "\nendpoint=" + v["Endpoint"] + "\n"
	for _, a := range strings.Split(v["AllowedIPs"], ", ") {
		cfg += "allowed_ip=" + a + "\n"
	}
	if err := d.IpcSet(cfg); err != nil {
		die(err)
	}
	if err := d.Up(); err != nil {
		die(err)
	}
	return tn
}

func main() {
	a := os.Args[1:]
	switch a[0] {
	case "world":
		go listen("172.30.1.2:1081", provider("10.201.0.1"))
		go listen("172.30.1.2:1082", provider("10.202.0.1"))
		go listen("198.51.100.10:80", func(c net.Conn) { time.Sleep(time.Second); c.Close() })
		for _, ip := range []string{"149.154.167.51", "149.154.167.91"} {
			go listen(ip+":443", dc)
		}
		select {}
	case "socks":
		c, err := net.DialTimeout("tcp4", a[1], 3*time.Second)
		if err != nil {
			die("closed")
		}
		message(c, a[2])
	case "wg", "wgtcp":
		tn := wg(a[1])
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		c, err := tn.DialContext(ctx, "tcp4", a[2])
		if err != nil {
			die("closed")
		}
		if a[0] == "wgtcp" {
			fmt.Println("open")
			return
		}
		message(c, a[3])
	}
}
