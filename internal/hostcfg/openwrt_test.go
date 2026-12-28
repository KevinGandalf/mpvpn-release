package hostcfg

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsOpenWrt(t *testing.T) {
	old := openWrtRelease
	defer func() { openWrtRelease = old }()
	openWrtRelease = filepath.Join(t.TempDir(), "openwrt_release")
	if IsOpenWrt() {
		t.Fatal("no release file: not OpenWrt")
	}
	if err := os.WriteFile(openWrtRelease, []byte("DISTRIB_ID='OpenWrt'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !IsOpenWrt() {
		t.Fatal("release file present: OpenWrt")
	}
}
