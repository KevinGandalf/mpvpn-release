//go:build !linux

package updater

import "os"

func dropCache(*os.File) {}
