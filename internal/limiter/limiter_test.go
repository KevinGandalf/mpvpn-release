package limiter

import (
	"sync"
	"testing"
)

func TestAcquireRelease(t *testing.T) {
	l := New(2, 2, []string{"a"})
	if !l.Acquire("a") || !l.Acquire("a") {
		t.Fatal("expected two acquires")
	}
	if l.Acquire("a") {
		t.Fatal("expected global limit")
	}
	l.Release("a")
	if !l.Acquire("a") {
		t.Fatal("expected acquire after release")
	}
}

func TestPerUplinkLimit(t *testing.T) {
	l := New(100, 1, []string{"a", "b"})
	if !l.Acquire("a") {
		t.Fatal("a")
	}
	if l.Acquire("a") {
		t.Fatal("per-uplink")
	}
	if !l.Acquire("b") {
		t.Fatal("b should still work")
	}
}

func TestConcurrent(t *testing.T) {
	l := New(50, 50, []string{"a"})
	var wg sync.WaitGroup
	ok := 0
	var mu sync.Mutex
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.Acquire("a") {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 50 {
		t.Fatalf("got %d successful acquires, want 50", ok)
	}
	if l.GlobalActive() != 50 {
		t.Fatalf("global %d", l.GlobalActive())
	}
}
