//go:build obfs

package uplink

import (
	"context"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/obfuscation"
)

// TestTransportFallbackHTTPS: [Transport] Order = udp, https – UDP is dead,
// the uplink falls back to the HTTPS wrapper of its [Obfuscation] section.
func TestTransportFallbackHTTPS(t *testing.T) {
	srvPort, cliPort, deadPort := 40251, 40252, 40259
	aPriv, aPub := mustWGKey(t)
	bPriv, bPub := mustWGKey(t)
	server, err := NewWGUplink("srv", "private_key="+bPriv+"\nlisten_port="+strconv.Itoa(srvPort)+"\npublic_key="+aPub+"\nallowed_ip=10.9.4.1/32\n", netip.MustParseAddr("10.9.4.2"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	tcpHello(t, server, "10.9.4.2", 18094, "hello https chain")
	osrv := obfuscation.NewWithOptions(obfuscation.Options{Mode: "websocket", Listen: "127.0.0.1:0",
		Target: "127.0.0.1:" + strconv.Itoa(srvPort), Token: "chain-token", Cache: t.TempDir()})
	go func() { _ = osrv.Start() }()
	defer osrv.Shutdown(context.Background())
	for i := 0; osrv.Addr() == nil && i < 100; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if osrv.Addr() == nil {
		t.Fatal("obfuscation server did not start")
	}
	conf := "[Interface]\nPrivateKey = " + aPriv + "\nAddress = 10.9.4.1/32\nListenPort = " + strconv.Itoa(cliPort) +
		"\n[Peer]\nPublicKey = " + bPub + "\nAllowedIPs = 10.9.4.2/32\nEndpoint = 127.0.0.1:" + strconv.Itoa(deadPort) + "\nPersistentKeepalive = 1\n" +
		"[Obfuscation]\nURL = wss://" + osrv.Addr().String() + "/tunnel\nToken = chain-token\nPin = " + osrv.Fingerprint() + "\n" +
		"[Transport]\nOrder = udp, https\nSwitchAfter = 2\n"
	client, err := NewWGUplink("cli", conf, netip.MustParseAddr("10.9.4.1"), 1420, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	dialHello(t, client, "10.9.4.2:18094", "hello https chain", 30*time.Second)
	if got := client.Status()["transport"]; got != "https" {
		t.Fatalf("transport %v", got)
	}
}
