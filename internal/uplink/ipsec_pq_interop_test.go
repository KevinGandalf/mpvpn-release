package uplink

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	ipsec "github.com/n0madic/go-ipsec"
)

// TestIPsecPQInterop runs against a strongSwan 6 responder with ML-KEM set
// up by tests/ipsec-pq-interop.sh (MPVPN_IKEPQ_SERVER). Skipped otherwise.
func TestIPsecPQInterop(t *testing.T) {
	srv := os.Getenv("MPVPN_IKEPQ_SERVER")
	if srv == "" {
		t.Skip("needs tests/ipsec-pq-interop.sh (strongSwan 6 responder)")
	}
	if os.Getenv("MPVPN_IKE_NOMARK") != "" {
		IPsecDialer = func(ctx context.Context, network, _ string) (net.PacketConn, error) {
			return net.ListenUDP("udp4", nil)
		}
		defer func() { IPsecDialer = nil }()
	}
	classic := os.Getenv("MPVPN_IKEPQ_CLASSIC") // strongSwan without ML-KEM
	target := "172.31.255.1:8080"
	profile := func(id, extra string) string {
		host := srv
		if id == "classic@test" {
			host = classic
		}
		return "[IKEv2]\nServer = " + host + "\nRemoteID = gw.test\nLocalID = " + id + "\nPSK = psk-test-secret\n" + extra
	}
	expectKX := func(t *testing.T, st map[string]any, kx string, pq bool) {
		t.Helper()
		if st["group"] != kx || st["pq"] != pq {
			t.Fatalf("key exchange %v (pq %v), want %s (pq %v)", st["group"], st["pq"], kx, pq)
		}
	}

	for _, tc := range []struct {
		name, id, extra, kx string
		pq                  bool
	}{
		{"mlkem768-require", "client@test", "PQ = require\n", "x25519+mlkem768", true},
		{"mlkem768-auto", "client@test", "", "x25519+mlkem768", true},
		{"mlkem1024", "k1024@test", "PQ = require\nKEM = mlkem1024\n", "x25519+mlkem1024", true},
		{"auto-classic-server", "classic@test", "", "x25519", false},
		{"off", "classic@test", "PQ = off\n", "x25519", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := NewIPsecUplink("pq-"+tc.name, profile(tc.id, tc.extra), 0, 1, false)
			if err != nil {
				t.Fatal(err)
			}
			defer u.Close()
			waitHTTP(t, u, target, 20*time.Second)
			expectKX(t, u.Status(), tc.kx, tc.pq)
			u.Close()
			checkUplink(t, "pq-"+tc.name, profile(tc.id, tc.extra), target)
		})
	}

	t.Run("require-classic-server", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_, err := ProbeIPsec(ctx, profile("classic@test", "PQ = require\n"))
		if err == nil || !strings.Contains(err.Error(), "post-quantum") {
			t.Fatalf("want a refusal naming post-quantum, got %v", err)
		}
		t.Logf("refused as expected: %v", err)
	})

	t.Run("switch-require", func(t *testing.T) {
		// the uplink's "PQ required" switch overrides PQ = auto
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		u, err := NewIPsecUplink("pq-switch", profile("classic@test", ""), 0, 1, true)
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		for ctx.Err() == nil {
			if e, _ := u.Status()["error"].(string); e != "" {
				if !strings.Contains(e, "post-quantum") {
					t.Fatalf("error %q", e)
				}
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("no refusal: %v", u.Status())
	})

	t.Run("probe", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		p, err := ProbeIPsec(ctx, profile("client@test", ""))
		if err != nil || !p.PQ || p.KeyExchange != "x25519+mlkem768" {
			t.Fatalf("probe %+v %v", p, err)
		}
	})

	// strongSwan rekeys the IKE SA every ~10 s: CREATE_CHILD_SA with ADDKE1,
	// then IKE_FOLLOWUP_KE – go-ipsec as responder.
	t.Run("server-rekey", func(t *testing.T) {
		logs := captureLogs(t)
		u, err := NewIPsecUplink("pq-srvrekey", profile("srvrekey@test", "PQ = require\n"), 0, 1, false)
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		waitHTTP(t, u, target, 20*time.Second)
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) && strings.Count(logs.String(), "IKE SA rekeyed (responder)") < 2 {
			_, _ = tryHTTP(u, target, 2*time.Second)
			time.Sleep(time.Second)
		}
		if n := strings.Count(logs.String(), "IKE SA rekeyed (responder)"); n < 2 || !strings.Contains(logs.String(), "kem=mlkem768") {
			t.Fatalf("%d server rekeys with ML-KEM in 45 s; log:\n%s", n, logs.String())
		}
		waitHTTP(t, u, target, 10*time.Second)
		if u.Heals() != 0 {
			t.Fatalf("rekeys caused %d reconnects", u.Heals())
		}
		expectKX(t, u.Status(), "x25519+mlkem768", true)
	})

	// go-ipsec rekeys the IKE SA itself (short lifetime): IKE_FOLLOWUP_KE as
	// initiator. Straight on the library, MPVPN keeps the default lifetime.
	t.Run("client-rekey", func(t *testing.T) {
		logs := captureLogs(t)
		c, err := ikev2conf.Parse(profile("client@test", "PQ = require\n"))
		if err != nil {
			t.Fatal(err)
		}
		ic, err := buildIPsecConfig(c, 1400, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		ic.IKERekeyLifetime = 8 * time.Second
		ic.RekeyLifetime = time.Hour
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cl, err := ipsec.Dial(ctx, ic)
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		get := func() error {
			hc := &http.Client{Transport: &http.Transport{DialContext: cl.DialContext, DisableKeepAlives: true}, Timeout: 3 * time.Second}
			r, err := hc.Get("http://" + target + "/")
			if err == nil {
				r.Body.Close()
			}
			return err
		}
		deadline := time.Now().Add(40 * time.Second)
		for time.Now().Before(deadline) && strings.Count(logs.String(), "IKE SA rekeyed (initiator)") < 2 {
			_ = get()
			time.Sleep(time.Second)
		}
		if n := strings.Count(logs.String(), "IKE SA rekeyed (initiator)"); n < 2 || !strings.Contains(logs.String(), "kem=mlkem768") {
			t.Fatalf("%d client rekeys with ML-KEM in 40 s; log:\n%s", n, logs.String())
		}
		if err := get(); err != nil {
			t.Fatalf("traffic after rekeys: %v", err)
		}
		if kx, pq := cl.KeyExchange(); kx != "x25519+mlkem768" || !pq {
			t.Fatalf("key exchange %s %v", kx, pq)
		}
	})
}

// captureLogs sends slog's default logger (go-ipsec logs through the uplink's
// logger, derived from it) into a buffer for the test's duration.
func captureLogs(t *testing.T) *syncBuf {
	b := &syncBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(b, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return b
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
