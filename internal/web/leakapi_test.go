package web

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/geo"
	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
)

type leakUp struct {
	name    string
	healthy bool
}

func (u leakUp) Name() string { return u.name }
func (u leakUp) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return nil, errors.New("not used")
}
func (u leakUp) Healthy() bool             { return u.healthy }
func (u leakUp) Weight() int               { return 1 }
func (u leakUp) Active() int64             { return 0 }
func (u leakUp) RTT() time.Duration        { return 0 }
func (u leakUp) Metrics() *metrics.Counter { return nil }
func (u leakUp) Close() error              { return nil }

// A rate-limited IP service (HTTP 429 on a shared VPN exit IP) makes the exit
// IP unknown – it is not reported as a leak. A leak is an exit IP equal to
// the WAN IP.
func TestLeakVerdicts(t *testing.T) {
	old := leakLookup
	defer func() { leakLookup = old }()
	s := &AdminServer{}
	ctx := context.Background()

	leakLookup = func(context.Context, geo.DialFunc) (*geo.Info, error) {
		return nil, errors.New("ipinfo.io: HTTP 429; ipapi.co: HTTP 429; ifconfig.co: HTTP 429")
	}
	p := s.checkUplinkLeak(ctx, leakUp{"adguard-fra", true}, "91.0.0.1")
	if p.Leak || !p.Unknown || !strings.Contains(p.Reason, "429") {
		t.Fatalf("rate limited: %+v", p)
	}

	leakLookup = func(context.Context, geo.DialFunc) (*geo.Info, error) { return &geo.Info{IP: "91.0.0.1"}, nil }
	if p := s.checkUplinkLeak(ctx, leakUp{"bad", true}, "91.0.0.1"); !p.Leak || p.Unknown {
		t.Fatalf("exit = WAN must be a leak: %+v", p)
	}

	leakLookup = func(context.Context, geo.DialFunc) (*geo.Info, error) {
		return &geo.Info{IP: "169.150.209.170", City: "Frankfurt am Main", Country: "DE"}, nil
	}
	if p := s.checkUplinkLeak(ctx, leakUp{"adguard-fra", true}, "91.0.0.1"); p.Leak || p.Unknown || p.ExitIP != "169.150.209.170" {
		t.Fatalf("tunnelled: %+v", p)
	}
	if p := s.checkUplinkLeak(ctx, leakUp{"down", false}, "91.0.0.1"); p.Leak || p.Unknown {
		t.Fatalf("down uplink: %+v", p)
	}
}
