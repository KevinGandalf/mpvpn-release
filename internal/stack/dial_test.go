package stack

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

type fakeUp struct {
	name    string
	err     error // returned by DialContext
	hang    bool  // block until ctx is done
	dials   atomic.Int32
	kicks   atomic.Int32
	healthy bool
}

func (f *fakeUp) Name() string { return f.name }
func (f *fakeUp) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	f.dials.Add(1)
	if f.hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if f.err != nil {
		return nil, f.err
	}
	a, b := net.Pipe()
	_ = b.Close()
	return a, nil
}
func (f *fakeUp) Healthy() bool             { return f.healthy }
func (f *fakeUp) Weight() int               { return 1 }
func (f *fakeUp) Active() int64             { return 0 }
func (f *fakeUp) RTT() time.Duration        { return 0 }
func (f *fakeUp) Metrics() *metrics.Counter { return &metrics.Counter{} }
func (f *fakeUp) Close() error              { return nil }
func (f *fakeUp) Kick()                     { f.kicks.Add(1) }

// harness wires dialFailover to a fixed preference order and counts limiter use.
func harness(ups ...*fakeUp) (next func(map[string]bool) uplink.Uplink, other func(map[string]bool) bool,
	acq func(string) bool, rel func(string), held *atomic.Int32) {
	held = &atomic.Int32{}
	next = func(tried map[string]bool) uplink.Uplink {
		for _, u := range ups {
			if !tried[u.name] && u.healthy {
				return u
			}
		}
		return nil
	}
	other = func(tried map[string]bool) bool { return next(tried) != nil }
	acq = func(string) bool { held.Add(1); return true }
	rel = func(string) { held.Add(-1) }
	return
}

func TestDialFailsOverToNextUplink(t *testing.T) {
	dead := &fakeUp{name: "dead", hang: true, healthy: true}
	good := &fakeUp{name: "good", healthy: true}
	next, other, acq, rel, held := harness(dead, good)

	start := time.Now()
	c, up, err := dialFailover(dead, next, other, "1.1.1.1:443", acq, rel)
	if err != nil {
		t.Fatalf("expected failover, got %v", err)
	}
	c.Close()
	if up.Name() != "good" {
		t.Fatalf("connected via %s", up.Name())
	}
	if el := time.Since(start); el > dialAttempt+time.Second {
		t.Fatalf("dead uplink held the connect for %v (attempt budget %v)", el, dialAttempt)
	}
	if dead.kicks.Load() != 1 {
		t.Error("failed uplink's health check was not kicked")
	}
	if held.Load() != 1 {
		t.Errorf("limiter slots held = %d, want 1 (only the winning uplink)", held.Load())
	}
}

func TestDialRefusedIsFinal(t *testing.T) {
	a := &fakeUp{name: "a", err: errors.New("connect tcp 1.2.3.4:80: connection was refused"), healthy: true}
	b := &fakeUp{name: "b", healthy: true}
	next, other, acq, rel, held := harness(a, b)
	if _, _, err := dialFailover(a, next, other, "1.2.3.4:80", acq, rel); err == nil {
		t.Fatal("refused must be returned")
	}
	if b.dials.Load() != 0 {
		t.Fatal("refused destination was retried on another uplink")
	}
	if a.kicks.Load() != 0 {
		t.Error("a refusal says nothing about the tunnel: no health kick")
	}
	if held.Load() != 0 {
		t.Errorf("limiter leak: %d", held.Load())
	}
}

func TestDialLastUplinkGetsFullBudget(t *testing.T) {
	// Only one uplink: its attempt is not cut to dialAttempt.
	slow := &fakeUp{name: "only", hang: true, healthy: true}
	next, other, acq, rel, held := harness(slow)
	ctxStart := time.Now()
	done := make(chan struct{})
	go func() {
		_, _, _ = dialFailover(slow, next, other, "x:1", acq, rel)
		close(done)
	}()
	select {
	case <-done:
		t.Fatalf("single uplink gave up after %v; it should use the full %v", time.Since(ctxStart), dialTotal)
	case <-time.After(dialAttempt + 500*time.Millisecond):
	}
	<-done
	if held.Load() != 0 {
		t.Errorf("limiter leak: %d", held.Load())
	}
}

func TestDialAllFail(t *testing.T) {
	e := errors.New("i/o timeout")
	a := &fakeUp{name: "a", err: e, healthy: true}
	b := &fakeUp{name: "b", err: e, healthy: true}
	next, other, acq, rel, held := harness(a, b)
	if _, _, err := dialFailover(a, next, other, "x:1", acq, rel); err == nil {
		t.Fatal("expected error")
	}
	if a.dials.Load() != 1 || b.dials.Load() != 1 {
		t.Fatalf("each uplink should be tried once: a=%d b=%d", a.dials.Load(), b.dials.Load())
	}
	if held.Load() != 0 {
		t.Errorf("limiter leak: %d", held.Load())
	}
}

func TestDialNoUplink(t *testing.T) {
	next, other, acq, rel, _ := harness()
	if _, _, err := dialFailover(nil, next, other, "x:1", acq, rel); err == nil {
		t.Fatal("expected error without uplinks")
	}
}

type suspectUp struct {
	fakeUp
	sus bool
}

func (s *suspectUp) Suspect() bool { return s.sus }

func TestPreferTrusted(t *testing.T) {
	a := &suspectUp{fakeUp: fakeUp{name: "a", healthy: true}, sus: true}
	b := &suspectUp{fakeUp: fakeUp{name: "b", healthy: true}}
	got := preferTrusted([]uplink.Uplink{a, b})
	if len(got) != 1 || got[0].Name() != "b" {
		t.Fatalf("suspect uplink not set aside: %v", names(got))
	}
	b.sus = true
	if got := preferTrusted([]uplink.Uplink{a, b}); len(got) != 2 {
		t.Fatal("all suspect: keep everyone rather than nothing")
	}
	b.sus, b.healthy = false, false
	if got := preferTrusted([]uplink.Uplink{a, b}); len(got) != 2 {
		t.Fatal("the only non-suspect is down: keep everyone")
	}
}

func names(u []uplink.Uplink) []string {
	var n []string
	for _, x := range u {
		n = append(n, x.Name())
	}
	return n
}

func TestAttemptBudget(t *testing.T) {
	for _, c := range []struct{ rtt, want time.Duration }{
		{0, dialAttempt},
		{40 * time.Millisecond, dialAttemptMin},
		{200 * time.Millisecond, 1600 * time.Millisecond},
		{2 * time.Second, dialAttempt},
	} {
		if got := attemptBudget(c.rtt); got != c.want {
			t.Errorf("rtt %v: budget %v, want %v", c.rtt, got, c.want)
		}
	}
}
