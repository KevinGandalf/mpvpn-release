//go:build obfs

package uplink

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/obfuscation"
)

// End to end over the obfuscation wrapper: a WireGuard uplink (client) talks
// to a second userspace WireGuard peer (server) through MPVPN's obfuscation
// server (WebSocket over TLS, self-signed, pinned).
//
//	always               only HTTPS
//	auto, UDP reachable  stays on direct UDP
//	auto, UDP dead       switches to HTTPS
func TestObfuscationEndToEnd(t *testing.T) {
	cases := []struct {
		name, mode    string
		udpReachable  bool
		wantTransport string
		base          int
	}{
		{"always", "always", true, "https", 40140},
		{"auto-udp", "auto", true, "udp", 40150},
		{"auto-blocked", "auto", false, "https", 40160},
	}
	oldAfter := obfsAutoAfter
	obfsAutoAfter = 2 * time.Second
	defer func() { obfsAutoAfter = oldAfter }()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srvPort, cliPort, deadPort := tc.base+1, tc.base+2, tc.base+9
			aPriv, aPub := mustWGKey(t)
			bPriv, bPub := mustWGKey(t)
			// server peer: plain UDP on srvPort, learns the client's address
			srvConf := "private_key=" + bPriv + "\nlisten_port=" + strconv.Itoa(srvPort) + "\npublic_key=" + aPub + "\nallowed_ip=10.9.0.1/32\n"
			server, err := NewWGUplink("srv", srvConf, netip.MustParseAddr("10.9.0.2"), 1420, 1, false)
			if err != nil {
				t.Skipf("server peer: %v", err)
			}
			defer server.Close()
			ln, err := server.net.Load().ListenTCP(&net.TCPAddr{IP: net.ParseIP("10.9.0.2"), Port: 18081})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					_, _ = c.Write([]byte("hello obfs"))
					c.Close()
				}
			}()

			osrv := obfuscation.NewWithOptions(obfuscation.Options{Mode: "websocket", Listen: "127.0.0.1:0",
				Target: "127.0.0.1:" + strconv.Itoa(srvPort), Token: "secret-token", Cache: t.TempDir()})
			go func() { _ = osrv.Start() }()
			defer osrv.Shutdown(context.Background())
			for i := 0; osrv.Addr() == nil && i < 100; i++ {
				time.Sleep(20 * time.Millisecond)
			}
			if osrv.Addr() == nil {
				t.Fatal("obfuscation server did not start")
			}
			ep := srvPort
			if !tc.udpReachable {
				ep = deadPort // nothing answers there: UDP "blocked"
			}
			cliConf := "[Interface]\nPrivateKey = " + aPriv + "\nAddress = 10.9.0.1/32\nListenPort = " + strconv.Itoa(cliPort) +
				"\n\n[Peer]\nPublicKey = " + bPub + "\nAllowedIPs = 10.9.0.2/32\nEndpoint = 127.0.0.1:" + strconv.Itoa(ep) +
				"\nPersistentKeepalive = 1\n\n[Obfuscation]\nURL = wss://" + osrv.Addr().String() + "/tunnel\nToken = secret-token\nMode = " + tc.mode +
				"\nPin = " + osrv.Fingerprint() + "\n"
			client, err := NewWGUplink("cli", cliConf, netip.MustParseAddr("10.9.0.1"), 1420, 1, false)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			deadline := time.Now().Add(20 * time.Second)
			for {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				c, err := client.DialContext(ctx, "tcp", "10.9.0.2:18081")
				cancel()
				if err == nil {
					b, _ := io.ReadAll(c)
					c.Close()
					if string(b) != "hello obfs" {
						t.Fatalf("got %q", b)
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("no connection through the tunnel: %v (transport %v)", err, client.Status()["transport"])
				}
				time.Sleep(200 * time.Millisecond)
			}
			if got := client.Status()["transport"]; got != tc.wantTransport {
				t.Fatalf("transport %v, want %s", got, tc.wantTransport)
			}
		})
	}
}

// TestObfuscationRemote runs the two halves on two machines, to check the
// fallback against a real firewall that only lets TCP 443 out:
//
//	server: OBFS_SERVE=:443 OBFS_SRV_PRIV=… OBFS_CLI_PUB=…  go test -tags obfs -run TestObfuscationRemote
//	        (WireGuard peer on UDP 51820, obfuscation on 443, HTTP 10.9.9.2:8080;
//	        prints the Pin and runs until killed)
//	client: OBFS_SERVER=host OBFS_PIN=… OBFS_CLI_PRIV=… OBFS_SRV_PUB=…  go test -tags obfs -run TestObfuscationRemote
//	        (auto mode, endpoint host:51820; passes when the HTTP page comes
//	        through and reports the transport it used)
func TestObfuscationRemote(t *testing.T) {
	env := func(k string) string { return os.Getenv(k) }
	switch {
	case env("OBFS_SERVE") != "":
		server, err := NewWGUplink("srv", "private_key="+env("OBFS_SRV_PRIV")+"\nlisten_port=51820\npublic_key="+env("OBFS_CLI_PUB")+"\nallowed_ip=10.9.9.1/32\n", netip.MustParseAddr("10.9.9.2"), 1420, 1, false)
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		ln, err := server.net.Load().ListenTCP(&net.TCPAddr{IP: net.ParseIP("10.9.9.2"), Port: 8080})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("hello through 443"))
				c.Close()
			}
		}()
		osrv := obfuscation.NewWithOptions(obfuscation.Options{Mode: "websocket", Listen: env("OBFS_SERVE"), Target: "127.0.0.1:51820", Token: "remote-test-token", Cache: t.TempDir()})
		go func() { t.Log(osrv.Start()) }()
		for i := 0; osrv.Fingerprint() == "" && i < 100; i++ {
			time.Sleep(20 * time.Millisecond)
		}
		fmt.Println("OBFS_PIN=" + osrv.Fingerprint())
		select {}
	case env("OBFS_SERVER") != "":
		conf := "[Interface]\nPrivateKey = " + env("OBFS_CLI_PRIV") + "\nAddress = 10.9.9.1/32\n\n[Peer]\nPublicKey = " + env("OBFS_SRV_PUB") +
			"\nAllowedIPs = 10.9.9.2/32\nEndpoint = " + env("OBFS_SERVER") + ":51820\nPersistentKeepalive = 5\n\n[Obfuscation]\nURL = wss://" + env("OBFS_SERVER") +
			":443/tunnel\nToken = remote-test-token\nMode = auto\nPin = " + env("OBFS_PIN") + "\n"
		client, err := NewWGUplink("cli", conf, netip.MustParseAddr("10.9.9.1"), 1380, 1, false)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		start := time.Now()
		for {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			c, err := client.DialContext(ctx, "tcp", "10.9.9.2:8080")
			cancel()
			if err == nil {
				b, _ := io.ReadAll(c)
				c.Close()
				t.Logf("got %q after %s via %v", b, time.Since(start).Round(time.Second), client.Status()["transport"])
				if string(b) != "hello through 443" {
					t.Fatal("wrong answer")
				}
				return
			}
			if time.Since(start) > 90*time.Second {
				t.Fatalf("no connection: %v (transport %v)", err, client.Status()["transport"])
			}
			time.Sleep(time.Second)
		}
	default:
		t.Skip("OBFS_SERVE / OBFS_SERVER not set")
	}
}
