package updater

import (
	"os"

	"golang.org/x/sys/unix"
)

// dropCache flushes the buffer cache of a block device so the read back
// comes from the medium, not from RAM (no-op for a regular file).
func dropCache(f *os.File) {
	_ = unix.IoctlSetInt(int(f.Fd()), unix.BLKFLSBUF, 0)
	_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
}
