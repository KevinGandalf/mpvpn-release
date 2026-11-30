package uplink

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// fakeRelay answers RegisterPeerV1 like a relay's configuration service and
// remembers the shared secret it derived.
func fakeRelay(t *testing.T, path string, secret *[]byte, gotParent, gotEph *[]byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		if r.URL.Path != path {
			w.Header().Set("Grpc-Status", "12")
			return
		}
		body, _ := io.ReadAll(r.Body)
		msg := body[5:]
		*gotParent, _ = pbField(msg, 1)
		*gotEph, _ = pbField(msg, 2)
		pq, _ := pbField(msg, 3)
		kem, _ := pbField(pq, 1)
		name, _ := pbField(kem, 1)
		key, _ := pbField(kem, 2)
		if string(name) != "ML-KEM-1024" {
			w.Header().Set("Grpc-Status", "3")
			return
		}
		ek, err := mlkem.NewEncapsulationKey1024(key)
		if err != nil {
			w.Header().Set("Grpc-Status", "3")
			return
		}
		ss, ct := ek.Encapsulate()
		*secret = ss
		resp := pbBytes(nil, 1, pbBytes(nil, 1, ct))
		out := make([]byte, 5+len(resp))
		binary.BigEndian.PutUint32(out[1:], uint32(len(resp)))
		copy(out[5:], resp)
		w.Write(out)
		w.Header().Set("Grpc-Status", "0")
	})
	srv := &http.Server{Handler: h2c.NewHandler(h, &http2.Server{})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func TestEphemeralNegotiation(t *testing.T) {
	var secret, parent, eph []byte
	addr := fakeRelay(t, "/tunnel_config.EphemeralPeer/RegisterPeerV1", &secret, &parent, &eph) // second path: tests the fallback
	old := ephemeralService
	ephemeralService = addr
	defer func() { ephemeralService = old }()
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := negotiateEphemeral(ctx, (&net.Dialer{}).DialContext, priv.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(res.psk[:], secret) {
		t.Fatal("PSK differs from the relay's shared secret")
	}
	if !bytes.Equal(parent, priv.PublicKey().Bytes()) {
		t.Fatal("parent key not sent")
	}
	k, _ := ecdh.X25519().NewPrivateKey(res.privateKey[:])
	if !bytes.Equal(eph, k.PublicKey().Bytes()) || bytes.Equal(eph, parent) {
		t.Fatal("ephemeral key does not match the new private key")
	}
}

func TestEphemeralNoService(t *testing.T) {
	old := ephemeralService
	ephemeralService = "127.0.0.1:1" // nothing listens
	defer func() { ephemeralService = old }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := negotiateEphemeral(ctx, (&net.Dialer{}).DialContext, make([]byte, 32))
	if err == nil || !strings.Contains(err.Error(), "post-quantum") {
		t.Fatalf("err = %v", err)
	}
}

func TestProtobufHelpers(t *testing.T) {
	b := pbBytes(pbBytes(nil, 1, []byte("a")), 1, []byte("bc"))
	b = append(b, 0x10, 0x05) // varint field 2, ignored
	if v := pbFields(b, 1); len(v) != 2 || string(v[1]) != "bc" {
		t.Fatalf("%q", v)
	}
}

func TestLooksLikeMullvad(t *testing.T) {
	mv := "[Interface]\nPrivateKey = cHJpdg==\nAddress = 10.66.12.34/32\nDNS = 10.64.0.1\n[Peer]\nPublicKey = cHVi\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n"
	other := "[Interface]\nPrivateKey = cHJpdg==\nAddress = 172.21.3.4/32\nDNS = 172.16.0.1\n[Peer]\nPublicKey = cHVi\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n"
	if !LooksLikeMullvad(mv, netip.MustParseAddr("10.66.12.34")) {
		t.Fatal("Mullvad address not detected")
	}
	if !LooksLikeMullvad(strings.Replace(mv, "10.66.12.34", "192.168.9.9", 1), netip.MustParseAddr("192.168.9.9")) {
		t.Fatal("Mullvad DNS not detected")
	}
	if LooksLikeMullvad(other, netip.MustParseAddr("172.21.3.4")) {
		t.Fatal("other provider taken for Mullvad")
	}
}

// Automatic mode holds traffic back only for the gate, then carries it
// classically; required mode keeps holding it back.
func TestPQAutoGate(t *testing.T) {
	defer func(d time.Duration) { pqAutoGate = d }(pqAutoGate)
	pqAutoGate = 50 * time.Millisecond
	u := &WGUplink{}
	u.pq = &ephemeralState{auto: true, since: time.Now()}
	if u.pqReady() {
		t.Fatal("auto: ready before the gate")
	}
	time.Sleep(80 * time.Millisecond)
	if !u.pqReady() {
		t.Fatal("auto: still held back after the gate")
	}
	u.pq = &ephemeralState{since: time.Now().Add(-time.Hour)}
	if u.pqReady() {
		t.Fatal("required: carried traffic without the post-quantum key")
	}
	u.pq.ready.Store(true)
	if !u.pqReady() {
		t.Fatal("ready after negotiation")
	}
}
