//go:build !linux

package main

// hardenProcess is a no-op on non-Linux platforms so cross-compiles stay
// clean. Core-dump suppression and memory locking are Linux-only (they use
// golang.org/x/sys/unix prlimit/mlockall semantics); the appliance ships on
// Alpine Linux, where the real implementation in harden_linux.go runs.
func hardenProcess() {}
