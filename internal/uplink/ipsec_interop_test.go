package uplink

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// TestIPsecInterop runs against a real strongSwan responder set up by
// tests/ipsec-interop.sh (MPVPN_IKE_SERVER, MPVPN_IKE_DIR). Skipped otherwise.
func TestIPsecInterop(t *testing.T) {
	srv, dir := os.Getenv("MPVPN_IKE_SERVER"), os.Getenv("MPVPN_IKE_DIR")
	if srv == "" || dir == "" {
		t.Skip("needs tests/ipsec-interop.sh (strongSwan responder)")
	}
	if os.Getenv("MPVPN_IKE_NOMARK") != "" {
		IPsecDialer = func(ctx context.Context, network, _ string) (net.PacketConn, error) {
			return net.ListenUDP("udp4", nil)
		}
		defer func() { IPsecDialer = nil }()
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	caDER, _ := os.ReadFile(filepath.Join(dir, "ca.der"))
	eap := func(pass, rid string, ca []byte) string {
		c, err := ikev2conf.Build(srv, rid, "alice", pass, "", "", ca)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	target := "172.31.255.1:8080"

	t.Run("eap-pem", func(t *testing.T) { checkUplink(t, "ike-eap", eap("s3cret-pass", "vpn.test", caPEM), target) })
	t.Run("eap-der", func(t *testing.T) { checkUplink(t, "ike-der", eap("s3cret-pass", "vpn.test", caDER), target) })
	t.Run("psk", func(t *testing.T) {
		c, err := ikev2conf.Build(srv, "gw.test", "", "", "psk-test-secret", "client@test", nil)
		if err != nil {
			t.Fatal(err)
		}
		checkUplink(t, "ike-psk", c, target)
	})

	probe := func(conf string) (*IPsecProbe, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return ProbeIPsec(ctx, conf)
	}
	t.Run("probe", func(t *testing.T) {
		p, err := probe(eap("s3cret-pass", "vpn.test", caPEM))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(p.LocalIP, "10.120.0.") || len(p.DNS) == 0 || p.DNS[0] != "10.120.0.1" {
			t.Fatalf("probe: %+v", p)
		}
	})
	// refused for the right reason – a timeout would mean the test proves nothing
	for _, tc := range []struct {
		name, conf string
		want       []string // one of these in the error
	}{
		{"wrong-password", eap("wrong", "vpn.test", caPEM), []string{"AUTHENTICATION_FAILED", "EAP", "MSCHAP", "auth"}},
		{"wrong-remote-id", eap("s3cret-pass", "other.test", caPEM), []string{"identity", "IDr", "SAN", "name", "AUTHENTICATION_FAILED", "certificate"}},
		{"untrusted-ca", eap("s3cret-pass", "vpn.test", nil), []string{"certificate", "x509", "unknown authority", "verify"}}, // system roots do not know the test CA
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := probe(tc.conf)
			if err == nil {
				t.Fatal("connected")
			}
			msg := err.Error()
			if strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline") || strings.Contains(msg, "canceled") {
				t.Fatalf("not refused but timed out: %v", err)
			}
			for _, w := range tc.want {
				if strings.Contains(strings.ToLower(msg), strings.ToLower(w)) {
					t.Logf("refused as expected: %v", err)
					return
				}
			}
			t.Fatalf("refused for an unexpected reason: %v", err)
		})
	}

	t.Run("reconnect-after-server-delete", func(t *testing.T) {
		u, err := NewIPsecUplink("ike-rc", eap("s3cret-pass", "vpn.test", caPEM), 0, 1, false)
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		waitHTTP(t, u, target, 20*time.Second)
		ip1 := u.Status()["ip"]
		// the server terminates every IKE SA (sends DELETE)
		uri := "unix://" + filepath.Join(dir, "charon.vici")
		out, err := exec.Command("swanctl", "--terminate", "--ike", "eap", "--uri", uri, "--timeout", "5").CombinedOutput()
		t.Logf("swanctl --terminate: %v %s", err, strings.TrimSpace(string(out)))
		// recovers: go-ipsec reconnects (or run() redials), a new stack is attached
		deadline := time.Now().Add(90 * time.Second)
		for u.Heals() == 0 && time.Now().Before(deadline) {
			// traffic makes DPD / ESP failures surface sooner
			_, _ = tryHTTP(u, target, 2*time.Second)
			time.Sleep(time.Second)
		}
		if u.Heals() == 0 {
			t.Fatalf("no reconnect within 90s (status %v)", u.Status())
		}
		waitHTTP(t, u, target, 30*time.Second)
		t.Logf("reconnected: ip %v -> %v, heals %d", ip1, u.Status()["ip"], u.Heals())
	})
}

func checkUplink(t *testing.T, name, conf, target string) {
	t.Helper()
	u, err := NewIPsecUplink(name, conf, 0, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	waitHTTP(t, u, target, 20*time.Second)
	st := u.Status()
	if ip, _ := st["ip"].(string); !strings.HasPrefix(ip, "10.120.0.") {
		t.Fatalf("status %v", st)
	}
	if u.DNSServer() != "10.120.0.1:53" {
		t.Fatalf("provider DNS %q", u.DNSServer())
	}
	// ICMP through the tunnel (the health probes use it)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	echo, _ := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: 7, Seq: 1, Data: []byte("mpvpn")}}).Marshal(nil)
	reply, err := u.Ping(ctx, netip.MustParseAddr("172.31.255.1"), echo)
	if err != nil {
		t.Fatalf("ping through the tunnel: %v", err)
	}
	if m, err := icmp.ParseMessage(1, reply); err != nil || m.Type != ipv4.ICMPTypeEchoReply {
		t.Fatalf("ping reply: %v %v", m, err)
	}
	// a larger transfer (several ESP packets per direction, MTU)
	start := time.Now()
	c, err := u.DialContext(ctx, "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET /big.bin HTTP/1.0\r\nHost: x\r\n\r\n")
	n := 0
	br := bufio.NewReader(c)
	buf := make([]byte, 32<<10)
	for {
		k, err := br.Read(buf)
		n += k
		if err != nil {
			break
		}
	}
	if n < 2097152 {
		t.Fatalf("transfer through the tunnel: only %d bytes of 2 MiB", n)
	}
	t.Logf("%s: ip %v, %d bytes via HTTP in %v, status %v", name, st["ip"], n, time.Since(start).Round(time.Millisecond), st)
}

func tryHTTP(u *IPsecUplink, target string, d time.Duration) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	hc := &http.Client{Transport: &http.Transport{DialContext: u.DialContext, DisableKeepAlives: true}, Timeout: d}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+target+"/", nil)
	r, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	r.Body.Close()
	return r.StatusCode, nil
}

func waitHTTP(t *testing.T, u *IPsecUplink, target string, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	var last error
	for time.Now().Before(deadline) {
		code, err := tryHTTP(u, target, 3*time.Second)
		if err == nil && code == 200 {
			return
		}
		last = err
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("no HTTP through the tunnel within %v: %v (status %v)", d, last, u.Status())
}

var _ = net.Dial
