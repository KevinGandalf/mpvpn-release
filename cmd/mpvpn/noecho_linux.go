//go:build linux

package main

import "golang.org/x/sys/unix"

// noEcho switches terminal echo off and returns a function that restores it.
func noEcho(fd int) func() {
	t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return func() {} // not a terminal
	}
	old := *t
	t.Lflag &^= unix.ECHO
	_ = unix.IoctlSetTermios(fd, unix.TCSETS, t)
	return func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, &old) }
}
