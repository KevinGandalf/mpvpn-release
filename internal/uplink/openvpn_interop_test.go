//go:build ovpninterop

package uplink

// Interop test against a real OpenVPN server:
//
//	OVPN_PROFILE=client.ovpn OVPN_URL=http://10.89.0.1:8088/ \
//	  go test -tags ovpninterop -run TestOpenVPNInterop ./internal/uplink
//
// OVPN_HOLD (seconds) keeps fetching through the tunnel that long, e.g. to
// see a server renegotiation (reneg-sec) pass without errors.

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/openvpn"
)

func TestOpenVPNInterop(t *testing.T) {
	prof, url := os.Getenv("OVPN_PROFILE"), os.Getenv("OVPN_URL")
	if prof == "" || url == "" {
		t.Skip("OVPN_PROFILE / OVPN_URL not set")
	}
	b, err := os.ReadFile(prof)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("OVPN_DEBUG") != "" {
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
	}
	if r, _ := strconv.Atoi(os.Getenv("OVPN_RENEG")); r > 0 {
		ovpnTest.renegotiate = time.Duration(r) * time.Second
	}
	ovpnTest.noKeyExport = os.Getenv("OVPN_PRF") != ""
	u, err := NewOVPNUplink("interop", string(b), 1420, 1, os.Getenv("OVPN_REQUIRE_PQ") != "")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	probe := os.Getenv("OVPN_PROBE") // default: host:port of OVPN_URL
	if probe == "" {
		probe = strings.TrimPrefix(strings.TrimSuffix(url, "/"), "http://")
	}
	match := os.Getenv("OVPN_MATCH")
	if match == "" {
		match = "hello through openvpn"
	}
	StartHealth(u, probe, time.Second, 3*time.Second, 3)
	deadline := time.Now().Add(30 * time.Second)
	for !u.Healthy() {
		if time.Now().After(deadline) {
			t.Fatalf("uplink did not come up: %v", u.Status())
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("up: %v rtt=%s ekm=%v", u.Status(), u.RTT(), u.pushed.Load().(openvpn.Pushed).EKM)
	if want := os.Getenv("OVPN_EXPECT_GROUP"); want != "" {
		if g := u.pushed.Load().(openvpn.Pushed).Group; g != want {
			t.Fatalf("key exchange %q, want %q", g, want)
		}
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return u.DialContext(ctx, network, addr)
		},
	}}
	expectReconnect := os.Getenv("OVPN_EXPECT_RECONNECT") != ""
	fails := 0
	get := func() string {
		resp, err := client.Get(url)
		if err != nil {
			if expectReconnect {
				fails++
				return "(outage)"
			}
			t.Fatalf("GET through the tunnel: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}
	if body := get(); !strings.Contains(body, match) {
		t.Fatalf("unexpected body %q", body)
	} else {
		t.Logf("first fetch: %q", strings.TrimSpace(body))
	}
	hold, _ := strconv.Atoi(os.Getenv("OVPN_HOLD"))
	end := time.Now().Add(time.Duration(hold) * time.Second)
	n := 1
	for time.Now().Before(end) {
		time.Sleep(500 * time.Millisecond)
		if body := get(); !strings.Contains(body, match) && !strings.Contains(body, "(outage)") {
			t.Fatalf("fetch %d: %q", n, body)
		}
		n++
	}
	t.Logf("%d fetches, %d failed, reconnects=%d, status=%v", n, fails, u.Heals(), u.Status())
	if expectReconnect {
		expectReconnect = false
		if u.Heals() == 0 {
			t.Fatal("expected a reconnect")
		}
		deadline := time.Now().Add(20 * time.Second)
		for !u.Healthy() && time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
		}
		if body := get(); !strings.Contains(body, match) {
			t.Fatalf("after the reconnect: %q", body)
		}
		return
	}
	if u.Heals() != 0 {
		t.Fatalf("the tunnel reconnected %d times", u.Heals())
	}
}
