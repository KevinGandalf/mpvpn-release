package dns

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/balancer"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
	"github.com/KevinGandalf/mpvpn-Full/internal/rules"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/miekg/dns"
)

// fakeUplink answers DNS over an in-memory pipe; names starting with "slow."
// get their reply after a delay, as a lost/slow upstream would.
type fakeUplink struct{ m metrics.Counter }

func (f *fakeUplink) Name() string              { return "fake" }
func (f *fakeUplink) Healthy() bool             { return true }
func (f *fakeUplink) Weight() int               { return 1 }
func (f *fakeUplink) Active() int64             { return 0 }
func (f *fakeUplink) RTT() time.Duration        { return time.Millisecond }
func (f *fakeUplink) Metrics() *metrics.Counter { return &f.m }
func (f *fakeUplink) Close() error              { return nil }
func (f *fakeUplink) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		buf := make([]byte, 512)
		n, err := b.Read(buf)
		if err != nil {
			return
		}
		q := new(dns.Msg)
		if q.Unpack(buf[:n]) != nil {
			return
		}
		if strings.HasPrefix(q.Question[0].Name, "slow.") {
			time.Sleep(1500 * time.Millisecond)
		}
		r := new(dns.Msg)
		r.SetReply(q)
		out, _ := r.Pack()
		b.Write(out)
	}()
	return a, nil
}

func TestDispatchSlowQueryDoesNotBlockOthers(t *testing.T) {
	ups := uplink.NewSet([]uplink.Uplink{&fakeUplink{}})
	h := New(config.DNSConfig{TunnelDNS: "10.0.0.1:53", CacheSize: 16}, rules.New(nil), ups, balancer.NewFailover())
	srv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cl, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	query := func(name string) []byte {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		b, _ := m.Pack()
		return b
	}
	start := time.Now()
	h.Dispatch(nil, srv, cl.LocalAddr(), query("slow.example.org."), "slow.example.org", uplink.FlowKey{})
	h.Dispatch(nil, srv, cl.LocalAddr(), query("fast.example.org."), "fast.example.org", uplink.FlowKey{})

	_ = cl.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, _, err := cl.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	first := new(dns.Msg)
	if err := first.Unpack(buf[:n]); err != nil {
		t.Fatal(err)
	}
	if got := first.Question[0].Name; got != "fast.example.org." || time.Since(start) > time.Second {
		t.Fatalf("first answer %s after %s; fast query was held up by the slow one", got, time.Since(start))
	}
}

// AAAA queries are answered locally with no records and never reach an uplink.
func TestAAAAAnsweredEmptyWithoutUpstream(t *testing.T) {
	up := &countingUplink{}
	h := New(config.DNSConfig{TunnelDNS: "10.0.0.1:53", CacheSize: 16}, rules.New(nil), uplink.NewSet([]uplink.Uplink{up}), balancer.NewFailover())
	srv, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer srv.Close()
	cl, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer cl.Close()

	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeAAAA)
	b, _ := q.Pack()
	h.HandleUDP(srv, cl.LocalAddr(), b, "example.org", uplink.FlowKey{})

	_ = cl.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, _, err := cl.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	r := new(dns.Msg)
	if err := r.Unpack(buf[:n]); err != nil {
		t.Fatal(err)
	}
	if r.Id != q.Id || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
		t.Fatalf("AAAA reply: id=%d rcode=%d answers=%d", r.Id, r.Rcode, len(r.Answer))
	}
	if up.dials != 0 {
		t.Fatalf("AAAA query was forwarded through the tunnel (%d dials)", up.dials)
	}
}

type countingUplink struct {
	fakeUplink
	dials int
}

func (c *countingUplink) DialContext(ctx context.Context, n, a string) (net.Conn, error) {
	c.dials++
	return c.fakeUplink.DialContext(ctx, n, a)
}
