package stack

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/fremd"
)

func TestClientRuleset(t *testing.T) {
	if r := clientRuleset(nil); strings.Contains(r, "table inet mpvpn_fc {") {
		t.Fatalf("rules without clients:\n%s", r)
	}
	r := clientRuleset([]string{"mpfc1", "mpfc0"})
	for _, want := range []string{
		`iifname { "mpfc0", "mpfc1" } meta mark set 0x6d7076 ct mark set 0x6d7076`,
		`iifname { "mpfc0", "mpfc1" } counter drop comment "client namespaces reach no service of the box"`,
		`oifname { "mpfc0", "mpfc1" } ct direction original counter drop`,
		`ip saddr 10.231.0.0/16 oifname != { "mpfc0", "mpfc1" } masquerade`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, r)
		}
	}
	if fremd.Subnet.String() != clientSubnet || fremd.IfacePrefix != "mpfc" {
		t.Fatal("stack and fremd disagree on subnet or interface names")
	}
	fw.mu.Lock()
	fw.clients = []string{"mpfc0"}
	fw.mu.Unlock()
	defer func() { fw.mu.Lock(); fw.clients = nil; fw.mu.Unlock() }()
	full := FirewallRulesetTTL("mpvpn0", true, 0)
	if !strings.Contains(full, `iifname { "mpfc0" } meta mark 0x6d7076 accept comment "provider clients to their servers"`) ||
		!strings.Contains(full, `oifname { "mpfc0" } ct direction reply accept`) || !strings.Contains(full, "table ip mpvpn_fc_nat") {
		t.Fatalf("kill switch lacks the client rules:\n%s", full)
	}
	if nft, err := exec.LookPath("nft"); err == nil && os.Geteuid() == 0 {
		cmd := exec.Command(nft, "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(full)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft -c: %v\n%s", err, out)
		}
	}
}

// TestClientFirewallE2E runs inside the "box" namespace of
// tests/fremd-e2e.sh (MPVPN_FC_E2E=1): kill switch on, a client namespace,
// target 198.51.100.80:8081 "on the internet" answers with the peer address.
func TestClientFirewallE2E(t *testing.T) {
	if os.Getenv("MPVPN_FC_E2E") != "1" {
		t.Skip("run by tests/fremd-e2e.sh")
	}
	const target = "198.51.100.80:8081"
	if err := applyFirewall(t.TempDir(), "mpvpn0", true); err != nil {
		t.Fatal(err)
	}
	ns, err := fremd.CreateNamespace("e2e")
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	if err := SetClients([]string{ns.Host}, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer SetClients(nil, "")
	read := func(c net.Conn) string {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = c.Write([]byte("hi\n"))
		b := make([]byte, 128)
		n, _ := c.Read(b)
		return strings.TrimSpace(string(b[:n]))
	}

	// the box itself, unmarked: blocked by the kill switch (sanity)
	if c, err := net.DialTimeout("tcp4", target, 1500*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("kill switch is not active in the box")
	}
	// the client (unmarked, in its namespace): out over the WAN, NATed
	var got string
	if err := ns.Do(func() error {
		c, err := net.DialTimeout("tcp4", target, 3*time.Second)
		if err != nil {
			return err
		}
		got = read(c)
		return nil
	}); err != nil {
		t.Fatalf("client to its server: %v", err)
	}
	if got != "from 203.0.113.20" {
		t.Fatalf("client seen as %q, want the box's WAN address", got)
	}
	// MPVPN's marked socket in the namespace: never over the veth
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if c, err := ns.Dial(ctx, "tcp", target, ""); err == nil {
		c.Close()
		t.Fatal("marked connection left the namespace")
	}
	// from the internet into the namespace: dropped by the box
	var l net.Listener
	if err := ns.Do(func() error {
		var err error
		l, err = net.Listen("tcp4", ns.PeerAddr.String()+":9000")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	out, _ := exec.Command("ip", "netns", "exec", "fcinet", "python3", "-c",
		"import socket;s=socket.socket();s.settimeout(2)\ntry:\n s.connect(('"+ns.PeerAddr.String()+"',9000));print('open')\nexcept Exception as e:\n print('closed')").CombinedOutput()
	if strings.TrimSpace(string(out)) != "closed" {
		t.Fatalf("namespace reachable from the internet: %s", out)
	}
	// the namespace reaches no service of the box
	bl, err := net.Listen("tcp4", ns.HostAddr.String()+":9001")
	if err != nil {
		t.Fatal(err)
	}
	defer bl.Close()
	if err := ns.Do(func() error {
		c, err := net.DialTimeout("tcp4", bl.Addr().String(), 1500*time.Millisecond)
		if err == nil {
			c.Close()
			t.Error("namespace reached a service of the box")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
