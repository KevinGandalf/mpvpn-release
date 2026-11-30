package dns

import (
	"fmt"
	"testing"
)

func TestTopCountsSitesAndPaths(t *testing.T) {
	tp := NewTop(8)
	tp.Add("www.netflix.com.", "mullvad-fra")
	tp.Add("api.netflix.com", "mullvad-fra")
	tp.Add("assets.nflxext.com", "mullvad-fra")
	tp.Add("www.sparkasse.de", "direct")
	tp.Add("www.bbc.co.uk", "cache")
	tp.Add("nas.lan", "local")
	r := tp.Report(10, "")
	if r.Total != 6 || r.Domains[0].Domain != "netflix.com" || r.Domains[0].Count != 2 || r.Domains[0].Via["mullvad-fra"] != 2 {
		t.Fatalf("report: %+v", r)
	}
	seen := map[string]bool{}
	for _, d := range r.Domains {
		seen[d.Domain] = true
	}
	for _, want := range []string{"bbc.co.uk", "sparkasse.de", "nflxext.com", "nas.lan"} {
		if !seen[want] {
			t.Fatalf("missing %s in %+v", want, r.Domains)
		}
	}
	if f := tp.Report(10, "spark"); len(f.Domains) != 1 {
		t.Fatalf("filter: %+v", f)
	}
}

func TestTopIsBounded(t *testing.T) {
	tp := NewTop(100)
	for i := 0; i < 5000; i++ {
		tp.Add(fmt.Sprintf("www.site%d.org", i), "x")
		tp.Add("popular.com", "x")
	}
	r := tp.Report(1, "")
	if r.Sites > 100 || r.Domains[0].Domain != "popular.com" {
		t.Fatalf("sites=%d top=%+v", r.Sites, r.Domains)
	}
	tp.Reset()
	if r := tp.Report(5, ""); r.Total != 0 || len(r.Domains) != 0 {
		t.Fatalf("reset: %+v", r)
	}
}

// A nil Top (the state when Top-Domains are switched off) must make Add a
// no-op; this is what SetTopEnabled(false) relies on.
func TestTopNilReceiverIsNoop(t *testing.T) {
	var tp *Top
	tp.Add("www.netflix.com", "x") // must not panic
}

// SetTopEnabled(false) drops the counter so Add becomes a no-op and Top()
// returns nil; SetTopEnabled(true) brings it back and counting resumes.
func TestHandlerTopEnabledToggle(t *testing.T) {
	h := &Handler{top: NewTop(100)}
	if h.Top() == nil {
		t.Fatal("top should be present initially")
	}
	// Disable: Top() is nil, so the web layer reports an empty overview.
	h.SetTopEnabled(false)
	if h.Top() != nil {
		t.Fatal("Top() must be nil when disabled")
	}
	// Recording through the (nil) counter must be a no-op, not a panic.
	h.Top().Add("www.netflix.com", "x")
	// Re-enable: counting resumes from an empty table.
	h.SetTopEnabled(true)
	if h.Top() == nil {
		t.Fatal("Top() must be back after re-enabling")
	}
	h.Top().Add("www.netflix.com", "x")
	if r := h.Top().Report(5, ""); r.Total != 1 || len(r.Domains) != 1 || r.Domains[0].Domain != "netflix.com" {
		t.Fatalf("after re-enable: %+v", r)
	}
}
