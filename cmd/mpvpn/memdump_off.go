//go:build !devprofile

package main

import "log/slog"

// dumpMemory is a no-op in the release build (built without -tags devprofile).
// The SIGUSR1 registration in main.go is left in place so signal semantics do
// not change, but it carries no pprof heap-dump path: SIGUSR1 only logs a
// single debug line and writes no profile. Build with `make build-dev`
// (TAGS='obfs devprofile') to get the real heap dump from memdump_on.go.
func dumpMemory() {
	slog.Debug("memory: heap profiling is not built into this release (rebuild with -tags devprofile)")
}
