package osupdate

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func kernelRelease() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

// freeMB: space left for root on the file system of path (-1: unknown).
func freeMB(path string) int64 {
	var st unix.Statfs_t
	if unix.Statfs(path, &st) != nil {
		return -1
	}
	return int64(st.Bfree) * int64(st.Bsize) >> 20
}

// lock takes the job lock; the file closes (and unlocks) with the process.
func lock(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, errRunning
	}
	return f, nil
}

// detached: a session of its own, so that stopping the service or closing the
// terminal does not end a running upgrade.
func detached() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

func syncDisks() { unix.Sync() }
