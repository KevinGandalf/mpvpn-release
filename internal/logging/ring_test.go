package logging

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func record(level slog.Level, msg string, args ...any) slog.Record {
	r := slog.NewRecord(time.Now(), level, msg, 0)
	r.Add(args...)
	return r
}

// The ring keeps at most N entries and drops the oldest once full.
func TestRingKeepsAtMostNDropsOldest(t *testing.T) {
	h := NewRingHandler(3)
	for i := 0; i < 10; i++ {
		if err := h.Handle(context.Background(), record(slog.LevelInfo, fmt.Sprintf("m%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	got := h.Entries()
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3 (cap)", len(got))
	}
	want := []string{"m7", "m8", "m9"}
	for i, e := range got {
		if e.Message != want[i] {
			t.Fatalf("entry %d = %q, want %q (oldest first)", i, e.Message, want[i])
		}
	}
}

// Before the ring is full, only the entries written so far are returned.
func TestRingNotYetFull(t *testing.T) {
	h := NewRingHandler(5)
	_ = h.Handle(context.Background(), record(slog.LevelWarn, "a"))
	_ = h.Handle(context.Background(), record(slog.LevelError, "b"))
	got := h.Entries()
	if len(got) != 2 || got[0].Message != "a" || got[1].Message != "b" {
		t.Fatalf("entries = %+v", got)
	}
	if got[0].Level != "WARN" || got[1].Level != "ERROR" {
		t.Fatalf("levels not captured: %+v", got)
	}
}

// Attributes are captured as strings; WithAttrs/WithGroup write into the same
// shared buffer.
func TestRingCapturesAttrsAndSharesBuffer(t *testing.T) {
	h := NewRingHandler(10)
	_ = h.Handle(context.Background(), record(slog.LevelInfo, "plain", "domain", "netflix.com"))
	d := h.WithAttrs([]slog.Attr{slog.String("uplink", "fra")})
	_ = d.Handle(context.Background(), record(slog.LevelInfo, "withattr", "n", 3))
	g := h.WithGroup("dns")
	_ = g.Handle(context.Background(), record(slog.LevelInfo, "grouped", "q", "a"))
	got := h.Entries()
	if len(got) != 3 {
		t.Fatalf("derived handlers must share the buffer: got %d entries", len(got))
	}
	if got[0].Attrs["domain"] != "netflix.com" {
		t.Fatalf("attr not captured: %+v", got[0].Attrs)
	}
	if got[1].Attrs["uplink"] != "fra" || got[1].Attrs["n"] != "3" {
		t.Fatalf("WithAttrs not captured: %+v", got[1].Attrs)
	}
	if got[2].Attrs["dns.q"] != "a" {
		t.Fatalf("WithGroup prefix missing: %+v", got[2].Attrs)
	}
}

// The ring is concurrency-safe: concurrent writes never race or panic and the
// result stays bounded by the cap. Run with -race to catch data races.
func TestRingConcurrencySafe(t *testing.T) {
	h := NewRingHandler(100)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				_ = h.Handle(context.Background(), record(slog.LevelInfo, fmt.Sprintf("g%d-%d", g, i), "i", i))
			}
		}(g)
	}
	// Concurrent readers.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				_ = h.Entries()
			}
		}()
	}
	wg.Wait()
	if n := len(h.Entries()); n > 100 {
		t.Fatalf("ring exceeded cap: %d", n)
	}
}

// SetupWithRing must not create any log file: the ring is RAM-only. We run it
// in a temp working directory and assert nothing was written there.
func TestRingWritesNothingToDisk(t *testing.T) {
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)

	ring := SetupWithRing("debug", "text", 50)
	slog.Info("hello", "domain", "example.com")
	slog.Error("boom", "err", "x")
	if n := len(ring.Entries()); n != 2 {
		t.Fatalf("ring entries = %d, want 2", n)
	}
	entries, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("ring must not write to disk, found: %v", entries)
	}
}

// The ring honours the configured level gate via the fan-out: a debug line is
// dropped when the level is info.
func TestRingHonoursLevelGate(t *testing.T) {
	ring := SetupWithRing("info", "text", 10)
	slog.Debug("suppressed")
	slog.Info("kept")
	got := ring.Entries()
	if len(got) != 1 || got[0].Message != "kept" {
		t.Fatalf("level gate not applied: %+v", got)
	}
}
