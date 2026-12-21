package hy2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestVarintAndFrames(t *testing.T) {
	for _, v := range []uint64{0, 63, 64, 0x401, 16383, 16384, 1 << 30, 1<<62 - 1} {
		b := appendVarint(nil, v)
		got, err := readVarint(bytes.NewReader(b))
		if err != nil || got != v {
			t.Fatalf("varint %d: %d %v", v, got, err)
		}
	}
	if b := appendVarint(nil, frameTCPRequest); !bytes.Equal(b, []byte{0x44, 0x01}) {
		t.Fatalf("0x401 = % x", b)
	}
	br := bufio.NewReader(bytes.NewReader(tcpRequest("example.org:443")))
	if ft, _ := readVarint(br); ft != frameTCPRequest {
		t.Fatal(ft)
	}
	if a, err := readTCPRequest(br); err != nil || a != "example.org:443" {
		t.Fatal(a, err)
	}
	m := udpMsg{Session: 7, Packet: 9, Addr: "1.2.3.4:53", Data: bytes.Repeat([]byte("x"), 3000)}
	parts := fragment(m, 1200)
	if len(parts) != 3 {
		t.Fatalf("%d fragments", len(parts))
	}
	var d defrag
	var out []byte
	for i := len(parts) - 1; i >= 0; i-- { // out of order
		p, err := parseUDP(parts[i].encode())
		if err != nil || len(parts[i].encode()) > 1200 {
			t.Fatal(err)
		}
		if b, ok := d.feed(p); ok {
			out = b
		}
	}
	if !bytes.Equal(out, m.Data) {
		t.Fatal("defrag")
	}
}

// client is a minimal Hysteria2 client: HTTP/3 login, then streams/datagrams.
type client struct {
	qc *quic.Conn
	cc *http3.ClientConn
}

func dialClient(t *testing.T, addr string) *client {
	t.Helper()
	qc, err := quic.DialAddr(context.Background(), addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}, ServerName: "example.org"}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	tr := &http3.Transport{}
	return &client{qc: qc, cc: tr.NewClientConn(qc)}
}

func (c *client) do(t *testing.T, method, host, path, auth string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, "https://"+host+path, nil)
	if auth != "" {
		req.Header.Set("Hysteria-Auth", auth)
		req.Header.Set("Hysteria-CC-RX", "0")
	}
	resp, err := c.cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (c *client) tcp(t *testing.T, addr string) (*quic.Stream, bool, string) {
	t.Helper()
	str, err := c.qc.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	str.Write(tcpRequest(addr))
	br := bufio.NewReader(str)
	_ = str.SetReadDeadline(time.Now().Add(5 * time.Second))
	st, err := br.ReadByte()
	if err != nil {
		return str, false, err.Error()
	}
	msg, _ := readBytes(br, maxMessageLen)
	readBytes(br, maxPaddingLen)
	_ = str.SetReadDeadline(time.Time{})
	return str, st == 0, string(msg)
}

func TestServerEndToEnd(t *testing.T) {
	// echo services on loopback
	tl, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer tl.Close()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	ul, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer ul.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := ul.ReadFrom(b)
			if err != nil {
				return
			}
			ul.WriteTo(b[:n], a)
		}
	}()

	s, err := Start(Options{Listen: "127.0.0.1:0", HTTPS: true, CacheDir: t.TempDir(), allowLoopback: true,
		Auth: func(pw string) (string, bool) { return "phone", pw == "geheim" }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Fingerprint() == "" {
		t.Fatal("no pin for the self-signed certificate")
	}
	addr := s.Addr().String()

	// the HTTPS (TCP) side is an ordinary website that announces HTTP/3
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, Timeout: 5 * time.Second}
	r, err := hc.Get("https://" + s.TCPAddr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(body), "Welcome to nginx!") || !strings.Contains(r.Header.Get("Alt-Svc"), "h3=") {
		t.Fatalf("https masquerade: %v %q", r.Header, body)
	}

	c := dialClient(t, addr)
	// a browser / active probe over HTTP/3 sees the same website
	r = c.do(t, "GET", "example.org", "/", "")
	body, _ = io.ReadAll(r.Body)
	if r.StatusCode != 200 || !strings.Contains(string(body), "Welcome to nginx!") {
		t.Fatalf("h3 masquerade %d %q", r.StatusCode, body)
	}
	// a wrong password is answered like any other request (no hint)
	if r = c.do(t, "POST", "hysteria", "/auth", "falsch"); r.StatusCode == statusAuthOK {
		t.Fatal("wrong password accepted")
	}
	// TCP before the login: no proxying
	if _, ok, _ := c.tcp(t, tl.Addr().String()); ok {
		t.Fatal("TCP proxied without login")
	}
	c.qc.CloseWithError(0, "")

	c = dialClient(t, addr)
	defer c.qc.CloseWithError(0, "")
	r = c.do(t, "POST", "hysteria", "/auth", "geheim")
	if r.StatusCode != statusAuthOK || r.Header.Get("Hysteria-UDP") != "true" {
		t.Fatalf("login: %d %v", r.StatusCode, r.Header)
	}
	str, ok, msg := c.tcp(t, tl.Addr().String())
	if !ok {
		t.Fatalf("tcp: %s", msg)
	}
	str.Write([]byte("hallo durch den tunnel"))
	buf := make([]byte, 22)
	str.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(str, buf); err != nil || string(buf) != "hallo durch den tunnel" {
		t.Fatalf("echo %q %v", buf, err)
	}
	str.Close()
	// private addresses are refused without LAN access
	if _, ok, msg := c.tcp(t, "192.168.1.1:80"); ok || !strings.Contains(msg, "no allowed") {
		t.Fatalf("LAN reachable: %v %s", ok, msg)
	}
	// UDP, also larger than one datagram (fragmented both ways)
	big := bytes.Repeat([]byte("u"), 3000)
	for _, p := range fragment(udpMsg{Session: 1, Packet: 1, Addr: ul.LocalAddr().String(), Data: big}, 1100) {
		if err := c.qc.SendDatagram(p.encode()); err != nil {
			t.Fatal(err)
		}
	}
	var d defrag
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var got []byte
	for got == nil {
		b, err := c.qc.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatal("udp reply:", err)
		}
		m, err := parseUDP(b)
		if err != nil || m.Session != 1 || m.Addr != ul.LocalAddr().String() {
			t.Fatalf("udp msg %+v %v", m, err)
		}
		if out, ok := d.feed(m); ok {
			got = out
		}
	}
	if !bytes.Equal(got, big) {
		t.Fatalf("udp echo: %d bytes", len(got))
	}
	if ds := s.Devices()["phone"]; ds.Active != 1 || ds.LastSeen.IsZero() {
		t.Fatalf("devices %+v", s.Devices())
	}
}
