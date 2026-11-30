package stack

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMarkRuleset(t *testing.T) {
	on := MarkRuleset(true)
	for _, want := range []string{
		"table inet mpvpn_mark",
		"hook prerouting priority mangle",
		"meta mark set ct mark",
		"hook postrouting priority mangle",
		"meta mark 0x6d7076 ct mark set meta mark",
	} {
		if !strings.Contains(on, want) {
			t.Errorf("reply-mark ruleset lacks %q", want)
		}
	}
	off := MarkRuleset(false)
	if strings.Contains(off, "chain") || !strings.Contains(off, "delete table inet mpvpn_mark\n") {
		t.Fatalf("off must only remove the table, got:\n%s", off)
	}
	if strings.Contains(on, "flush ruleset") {
		t.Fatal("must never flush foreign rulesets")
	}
}

// Without nft, capture must still work: rp_filter goes loose and
// src_valid_mark is set.
func TestReplyMarkWithoutNft(t *testing.T) {
	oldNft, oldProc := lookNft, procSysNet
	lookNft = func() (string, error) { return "", errors.New("not found") }
	procSysNet = t.TempDir()
	defer func() { lookNft, procSysNet = oldNft, oldProc }()
	for _, ifc := range []string{"all", "default"} {
		d := filepath.Join(procSysNet, "ipv4", "conf", ifc)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "rp_filter"), []byte("1\n"), 0o644)
		_ = os.WriteFile(filepath.Join(d, "src_valid_mark"), []byte("0\n"), 0o644)
	}
	applyReplyMark(true)
	read := func(ifc, k string) string {
		b, _ := os.ReadFile(filepath.Join(procSysNet, "ipv4", "conf", ifc, k))
		return strings.TrimSpace(string(b))
	}
	if read("all", "src_valid_mark") != "1" {
		t.Error("src_valid_mark not set")
	}
	if read("all", "rp_filter") != "2" || read("default", "rp_filter") != "2" {
		t.Error("rp_filter not loosened without nft")
	}
}
