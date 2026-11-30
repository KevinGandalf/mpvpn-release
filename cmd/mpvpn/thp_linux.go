package main

import (
	"golang.org/x/sys/unix"
)

// With transparent huge pages set to "always" (the Alpine and many distro
// defaults) memory the Go runtime gives back to the kernel stays resident:
// the kernel keeps whole 2 MB pages. After a traffic peak MPVPN then kept
// ~200 MB it no longer used. Turning THP off for this process lets the
// scavenger really return idle heap. Packet buffers do not profit from huge
// pages, so nothing is lost.
func init() {
	_ = unix.Prctl(unix.PR_SET_THP_DISABLE, 1, 0, 0, 0)
}
