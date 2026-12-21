//go:build tailscale_e2e

package uplink_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/tailnet"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// TestTailscaleUplinkE2E runs inside the box namespace of
// tests/tailscale-e2e.sh (real Headscale, exit node, tailscaled).
func TestTailscaleUplinkE2E(t *testing.T) {
	bin := os.Getenv("TS_E2E_BIN")
	if bin == "" {
		t.Skip("run tests/tailscale-e2e.sh")
	}
	tailnet.TailscaledPath = filepath.Join(bin, "tailscaled")
	tailnet.TailscalePath = filepath.Join(bin, "tailscale")
	// directories the unprivileged mpvpn-ts user can traverse (t.TempDir is 0700)
	base, err := os.MkdirTemp("/tmp", "ts-e2e-box")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	_ = os.Chmod(base, 0o755)
	tailnet.RunDir = filepath.Join(base, "run")
	tailnet.StateDir = filepath.Join(base, "state")
	uplink.TailscaleStateDir = filepath.Join(base, "state")
	target, exitIP := os.Getenv("TS_E2E_TARGET"), os.Getenv("TS_E2E_EXITIP")

	// kill switch as MPVPN loads it, with the mark for the mpvpn-ts user
	uplink.OnTailscaleFirewall = func(uid uint32, ports []int, allow, dns []netip.Addr) {
		_ = stack.SetTailnet(stack.TailnetFirewall{UplinkUID: uid, UplinkPorts: ports, UplinkAllow: allow, UplinkDNS: dns})
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(stack.FirewallRuleset("mpvpn0", true))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft: %v %s", err, out)
		}
		t.Logf("tailscale_e2e: kill switch loaded, uid %d may reach UDP from %v and %v", uid, ports, allow)
	}
	conf := "[Tailscale]\nLoginServer = " + os.Getenv("TS_E2E_SERVER") + "\nAuthKey = " + os.Getenv("TS_E2E_KEY") + "\nExitNode = " + os.Getenv("TS_E2E_EXIT") + "\n"
	u, err := uplink.NewTailscaleUplink("ts-e2e", conf, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()

	// before login/exit node: refused, never direct
	if c, err := u.DialContext(context.Background(), "tcp", target+":8081"); err == nil {
		c.Close()
		t.Fatal("dial before the exit node is ready")
	}
	// the box itself cannot reach the target any more (kill switch)
	if c, err := net.DialTimeout("tcp", target+":8081", 2*time.Second); err == nil {
		c.Close()
		t.Fatal("box reaches the target past the kill switch")
	}
	t.Log("tailscale_e2e: box itself blocked by the kill switch")

	deadline := time.Now().Add(90 * time.Second)
	for !u.Daemon().Status().Ready(true) && time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
	}
	st := u.Daemon().Status()
	if !st.Ready(true) {
		t.Fatalf("not ready: %+v\n%s", st, "tailscale_e2e: "+strings.Join(u.Daemon().LogTail(), "\n    tailscale_e2e: "))
	}
	t.Logf("tailscale_e2e: logged in as %s %v, exit node %s online", st.Hostname, st.IPs, st.ExitNode)

	var body string
	for i := 0; i < 20; i++ { // the WireGuard path to the exit node may need a moment
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := u.DialContext(ctx, "tcp", target+":8081")
		if err != nil && (i == 0 || i == 19) {
			t.Logf("tailscale_e2e: dial attempt %d: %v", i, err)
		}
		if err == nil {
			_, _ = c.Write([]byte("hi\n"))
			b, _ := io.ReadAll(c)
			c.Close()
			body = string(b)
		}
		cancel()
		if body != "" {
			break
		}
		time.Sleep(time.Second)
	}
	if !strings.Contains(body, "from "+exitIP) {
		_ = os.WriteFile("/tmp/ts-e2e-boxlog.txt", []byte(strings.Join(u.Daemon().LogTail(), "\n")), 0o644)
		t.Fatalf("TCP through the exit node: %q\n%s", body, strings.Join(u.Daemon().LogTail(), "\n"))
	}
	t.Logf("tailscale_e2e: TCP through the exit node: %s", strings.TrimSpace(body))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	uc, err := u.DialContext(ctx, "udp", target+":8082")
	cancel()
	if err != nil {
		t.Fatalf("UDP associate: %v", err)
	}
	_ = uc.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = uc.Write([]byte("ping"))
	buf := make([]byte, 256)
	n, err := uc.Read(buf)
	uc.Close()
	if err != nil || !strings.Contains(string(buf[:n]), "ping from "+exitIP) {
		t.Fatalf("UDP through the exit node: %q %v", buf[:n], err)
	}
	t.Logf("tailscale_e2e: UDP through the exit node: %s", buf[:n])

	// exit node gone: connections fail (health marks the uplink down and the
	// balancer moves on) – they never leave from the box itself
	if k := os.Getenv("TS_E2E_KILL_EXIT"); k != "" {
		if out, err := exec.Command("sh", "-c", "ip netns exec tsexit "+k).CombinedOutput(); err != nil {
			t.Fatalf("kill exit node: %v %s", err, out)
		}
		time.Sleep(3 * time.Second)
		for i := 0; i < 3; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			c, err := u.DialContext(ctx, "tcp", target+":8081")
			if err == nil {
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = c.Write([]byte("hi\n"))
				b, _ := io.ReadAll(c)
				c.Close()
				if len(b) > 0 {
					cancel()
					t.Fatalf("connection works without the exit node: %q", b)
				}
			}
			cancel()
		}
		if out, err := exec.Command("nft", "list", "chain", "inet", "mpvpn_ts", "guard").CombinedOutput(); err == nil {
			for _, l := range strings.Split(string(out), "\n") {
				if strings.Contains(l, "counter") {
					t.Logf("tailscale_e2e: firewall: %s", strings.TrimSpace(l))
				}
			}
		}
		st := u.Daemon().Status()
		t.Logf("tailscale_e2e: exit node killed → no connection through the uplink (exit node reported online: %v)", st.ExitOnline)
	}
}
