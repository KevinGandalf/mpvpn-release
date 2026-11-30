package stack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeProc builds <tmp>/ipv6/conf/<iface>/disable_ipv6 = "0" for each iface.
func fakeProc(t *testing.T, ifaces ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, i := range ifaces {
		d := filepath.Join(root, "ipv6", "conf", i)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "disable_ipv6"), []byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := procSysNet
	procSysNet = root
	t.Cleanup(func() { procSysNet = old })
	return root
}

func value(t *testing.T, root, iface string) string {
	b, err := os.ReadFile(filepath.Join(root, "ipv6", "conf", iface, "disable_ipv6"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func noopRun(...string) (string, error) { return "", nil }

func TestBlockIPv6DisablesEverythingAndStaysOff(t *testing.T) {
	root := fakeProc(t, "all", "default", "lo", "eth0", "mpvpn0")
	st := &HostState{configured: true}
	if err := blockIPv6(noopRun, st); err != nil {
		t.Fatal(err)
	}
	for _, i := range []string{"all", "default", "lo", "eth0", "mpvpn0"} {
		if v := value(t, root, i); v != "1" {
			t.Fatalf("%s: disable_ipv6=%s after block", i, v)
		}
	}
	st.Restore() // stop / restart of MPVPN
	for _, i := range []string{"all", "default", "eth0"} {
		if v := value(t, root, i); v != "1" {
			t.Fatalf("%s: IPv6 re-enabled on stop (disable_ipv6=%s)", i, v)
		}
	}
}

// If IPv6 cannot be switched off, MPVPN must not start (fail closed).
func TestBlockIPv6FailsClosed(t *testing.T) {
	root := fakeProc(t, "all", "default")
	// An entry that cannot be written: a directory where the sysctl file should be.
	if err := os.MkdirAll(filepath.Join(root, "ipv6", "conf", "eth0", "disable_ipv6"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := blockIPv6(noopRun, &HostState{})
	if err == nil || !strings.Contains(err.Error(), "eth0") {
		t.Fatalf("expected an error naming eth0, got %v", err)
	}
}

func TestBlockIPv6NoIPv6Kernel(t *testing.T) {
	fakeProc(t) // no ipv6/conf at all
	if err := blockIPv6(noopRun, &HostState{}); err != nil {
		t.Fatalf("kernel without IPv6 must be fine: %v", err)
	}
}

// Forwarding MPVPN switched on must go off again when capture is off; an
// admin's own ip_forward=1 is left alone.
func TestForwardingOnlyUndoneIfOurs(t *testing.T) {
	root := fakeProc(t)
	if err := os.MkdirAll(filepath.Join(root, "ipv4"), 0o755); err != nil {
		t.Fatal(err)
	}
	fwd := filepath.Join(root, "ipv4", "ip_forward")
	state := t.TempDir()
	read := func() string { b, _ := os.ReadFile(fwd); return strings.TrimSpace(string(b)) }

	_ = os.WriteFile(fwd, []byte("0\n"), 0o644)
	enableForwarding(state)
	if read() != "1" {
		t.Fatal("not enabled")
	}
	disableOwnForwarding(state)
	if read() != "0" {
		t.Fatal("MPVPN's forwarding was left on")
	}

	_ = os.WriteFile(fwd, []byte("1\n"), 0o644) // admin's own setting
	enableForwarding(state)
	disableOwnForwarding(state)
	if read() != "1" {
		t.Fatal("admin's ip_forward=1 was switched off")
	}
}

func TestReassertIPv6(t *testing.T) {
	root := fakeProc(t, "all", "eth0")
	if err := blockIPv6(noopRun, &HostState{}); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "ipv6", "conf", "eth0", "disable_ipv6"), []byte("0\n"), 0o644) // e.g. a network manager
	fixed, failed := reassertIPv6()
	if len(fixed) != 1 || fixed[0] != "eth0" || len(failed) != 0 || value(t, root, "eth0") != "1" {
		t.Fatalf("fixed=%v failed=%v eth0=%s", fixed, failed, value(t, root, "eth0"))
	}
}
