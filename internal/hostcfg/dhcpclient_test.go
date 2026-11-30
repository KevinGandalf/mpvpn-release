package hostcfg

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestUdhcpcOpts(t *testing.T) {
	cases := []struct {
		name string
		c    DHCPClient
		want string
	}{
		{"defaults", DHCPClient{}, ""},
		{"no client-id", DHCPClient{ClientID: "none"}, "-C"},
		{"token client-id as type 0", DHCPClient{ClientID: "neutral"}, "-x 0x3d:006e65757472616c"},
		{"hex client-id 0x prefix", DHCPClient{ClientID: "0x0102AB"}, "-x 0x3d:0102ab"},
		{"bare even hex client-id", DHCPClient{ClientID: "deadbeef"}, "-x 0x3d:deadbeef"},
		{"vendor class", DHCPClient{ClientID: "none", VendorClass: "MSFT_5.0"}, "-C -V MSFT_5.0"},
		// the host name is never part of the udhcpc options (ifupdown-ng adds it)
		{"host name not in opts", DHCPClient{Hostname: "box", SendHostname: true}, ""},
	}
	for _, tc := range cases {
		got := tc.c.UdhcpcOpts()
		if got != tc.want {
			t.Errorf("%s: UdhcpcOpts() = %q, want %q", tc.name, got, tc.want)
		}
		if strings.ContainsAny(got, "\"'$`") || strings.Contains(got, "::") {
			t.Errorf("%s: %q must be plain words for udhcpc", tc.name, got)
		}
	}
}

func TestHostnameValue(t *testing.T) {
	if v := (DHCPClient{Hostname: "box", SendHostname: true}).HostnameValue(); v != "box" {
		t.Fatalf("got %q", v)
	}
	if v := (DHCPClient{Hostname: "box", SendHostname: false}).HostnameValue(); v != "" {
		t.Fatalf("send_hostname false must send none, got %q", v)
	}
}

func TestValidClientID(t *testing.T) {
	for _, ok := range []string{"", "none", "neutral", "0x01aabbcc", "deadbeef", "box-1.lan"} {
		if err := ValidClientID(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"0x1", "0xzz", "two words", `a"b`, "$(id)"} {
		if ValidClientID(bad) == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func testDHCPHost(t *testing.T) (*DHCPHost, string, string) {
	dir := t.TempDir()
	rec := filepath.Join(dir, "rec")
	hf := filepath.Join(dir, "hostname")
	os.WriteFile(hf, []byte("real-name\n"), 0o644)
	return &DHCPHost{
		Dir:          filepath.Join(dir, "dhcp"),
		SetHostname:  [][]string{{"sh", "-c", "printf '%s' \"$0\" > " + rec, "%s"}},
		HostnameFile: hf,
	}, filepath.Join(dir, "dhcp"), rec
}

func TestDHCPApplyFilesRemoveAndHostname(t *testing.T) {
	h, d, rec := testDHCPHost(t)
	if err := h.Apply(DHCPClient{Interface: "eth0", Hostname: "box", SendHostname: true, ClientID: "none"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "eth0.opts")); string(b) != "-C\n" {
		t.Fatalf("opts: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "eth0.hostname")); string(b) != "box\n" {
		t.Fatalf("hostname file: %q", b)
	}
	if b, _ := os.ReadFile(rec); string(b) != "box" {
		t.Fatalf("transient host name: %q", b)
	}
	h.RestoreHostname()
	if b, _ := os.ReadFile(rec); string(b) != "real-name" {
		t.Fatalf("host name not restored: %q", b)
	}
	// the files stay after a stop (configuration, valid after a crash)
	if _, err := os.Stat(filepath.Join(d, "eth0.opts")); err != nil {
		t.Fatal("opts file must stay")
	}
	h.Remove()
	if _, err := os.Stat(d); err == nil {
		t.Fatal("dir must be removed when the feature is off")
	}
}

func TestDHCPApplyNeedsInterface(t *testing.T) {
	h, _, _ := testDHCPHost(t)
	if h.Apply(DHCPClient{ClientID: "none"}) == nil {
		t.Fatal("missing interface must be an error")
	}
}

// The files are read by ifupdown-ng exactly like this; the result must be the
// intended udhcpc words and host name.
func TestDHCPFilesThroughShell(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	h, d, _ := testDHCPHost(t)
	h.SetHostname = nil
	if err := h.Apply(DHCPClient{Interface: "eth0", SendHostname: false, ClientID: "neutral", VendorClass: "x1"}); err != nil {
		t.Fatal(err)
	}
	script := `IFACE=eth0; o=$(eval echo "\$(cat ` + d + `/\$IFACE.opts 2>/dev/null)"); n=$(eval echo "\$(cat ` + d + `/\$IFACE.hostname 2>/dev/null || echo fallback)"); printf '%s|%s' "$o" "$n"`
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatal(err, string(out))
	}
	if string(out) != "-x 0x3d:006e65757472616c -V x1|" {
		t.Fatalf("shell view: %q", out)
	}
}
