package uplink

import (
	"context"
	"net"
	"testing"
)

func TestParseUpstream(t *testing.T) {
	for in, want := range map[string]string{
		"9.9.9.9":                         "9.9.9.9:53",
		"udp://1.1.1.1:5353":              "1.1.1.1:5353",
		"tls://9.9.9.9#dns.quad9.net":     "tls://9.9.9.9:853#dns.quad9.net",
		"tls://1.1.1.1":                   "tls://1.1.1.1:853",
		"https://dns.quad9.net/dns-query": "https://dns.quad9.net/dns-query",
		"https://cloudflare-dns.com":      "https://cloudflare-dns.com/dns-query",
	} {
		got, err := ParseUpstream(in)
		if err != nil || got != want {
			t.Errorf("%s -> %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"dns.quad9.net", "tls://dns.quad9.net", "2620:fe::fe", "https://[2620:fe::fe]/dns-query", "tls://9.9.9.9#bad name", "9.9.9.9:99999"} {
		if _, err := ParseUpstream(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Plain upstream round trip (fake resolver echoing the query back).
func TestDirectExchangeUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, a, err := pc.ReadFrom(buf)
		if err == nil {
			pc.WriteTo(append([]byte("R:"), buf[:n]...), a)
		}
	}()
	d := NewDirect([]string{"192.0.2.1:9", pc.LocalAddr().String()}) // first one never answers
	resp, err := d.Exchange(context.Background(), []byte("q"))
	if err != nil || string(resp) != "R:q" {
		t.Fatalf("resp=%q err=%v", resp, err)
	}
}
