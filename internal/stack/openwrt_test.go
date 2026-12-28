package stack

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSyncOpenWrt(t *testing.T) {
	is, run := isOpenWrt, openwrtSync
	defer func() { isOpenWrt, openwrtSync = is, run }()
	calls := 0
	openwrtSync = func() ([]byte, error) { calls++; return nil, nil }
	dir := t.TempDir()
	g := InputGuard{InboundUDP: []int{51830, 0, 51831}, InboundTCP: []int{443}}

	isOpenWrt = func() bool { return false }
	syncOpenWrt(dir, g)
	if _, err := os.Stat(filepath.Join(dir, openwrtPortsFile)); err == nil || calls != 0 {
		t.Fatal("other systems must not be touched")
	}

	isOpenWrt = func() bool { return true }
	syncOpenWrt(dir, InputGuard{})
	if calls != 0 {
		t.Fatal("no ports and none before: nothing to do")
	}
	syncOpenWrt(dir, g)
	syncOpenWrt(dir, g)
	b, _ := os.ReadFile(filepath.Join(dir, openwrtPortsFile))
	if string(b) != "udp 51830\nudp 51831\ntcp 443\n" || calls != 1 {
		t.Fatalf("got %q, %d calls, want one call", b, calls)
	}
	syncOpenWrt(dir, InputGuard{})
	if calls != 2 {
		t.Fatal("closed ports must be taken back")
	}
}
