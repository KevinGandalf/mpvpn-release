//go:build devprofile

// The SIGUSR1 heap profile is compiled in only with -tags devprofile (the dev
// build, see `make build-dev`). The release build (TAGS=obfs) uses the no-op
// stub in memdump_off.go, so the shipped binary carries no pprof heap-dump
// path and SIGUSR1 writes no profile.

package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
)

// dumpMemory (SIGUSR1) logs the Go runtime's memory figures and writes a heap
// profile to $TMPDIR/mpvpn-heap.pprof ("go tool pprof" reads it). Used to
// tell real growth (heap in use) from memory the runtime merely keeps.
func dumpMemory() {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	mb := func(v uint64) uint64 { return v >> 20 }
	slog.Info("memory",
		"goroutines", runtime.NumGoroutine(),
		"heap_alloc_mb", mb(ms.HeapAlloc), "heap_inuse_mb", mb(ms.HeapInuse),
		"heap_idle_mb", mb(ms.HeapIdle), "heap_released_mb", mb(ms.HeapReleased),
		"stack_mb", mb(ms.StackInuse), "sys_mb", mb(ms.Sys), "gc", ms.NumGC)
	p := filepath.Join(os.TempDir(), "mpvpn-heap.pprof")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		slog.Warn("memory: heap profile", "error", err)
		return
	}
	defer f.Close()
	if err := pprof.WriteHeapProfile(f); err == nil {
		slog.Info("memory: heap profile written", "path", p)
	}
}
