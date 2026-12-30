package uplink

// Post-quantum WireGuard with Mullvad's ephemeral peers.
//
// MPVPN's own implementation of the publicly documented exchange (no code
// from Mullvad's GPL tools): once the tunnel is up, the client registers a
// new, short-lived WireGuard key with the relay's configuration service
// inside the tunnel (gRPC over plain HTTP/2, port 1337) and sends ML-KEM
// encapsulation keys along. The relay answers with one ciphertext per key;
// the decapsulated secrets, XORed together, become the WireGuard pre-shared
// key. The device then switches to the ephemeral key with that PSK, so every
// following handshake is post-quantum safe.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/KevinGandalf/mpvpn-win/internal/core/pskservice"
	"github.com/KevinGandalf/mpvpn-win/internal/core/wgquick"
)

// ephemeralService is the relay's configuration service inside a Mullvad
// tunnel (the tunnel gateway).
var ephemeralService = "10.64.0.1:1337"

// rpc paths to try: the documented service, with the package names it has
// been published under.
var ephemeralPaths = []string{
	"/ephemeralpeer.EphemeralPeer/RegisterPeerV1",
	"/tunnel_config.EphemeralPeer/RegisterPeerV1",
}

const kemMLKEM1024 = "ML-KEM-1024"

// errNoEphemeralService: the server has no ephemeral peer service (not a
// Mullvad relay, or an old one).
var errNoEphemeralService = errors.New("the server offers no post-quantum key exchange for WireGuard (Mullvad ephemeral peer service not reachable)")

type ephemeralResult struct {
	privateKey [32]byte // new device key (ephemeral)
	psk        [32]byte
	kems       []string
	renew      time.Duration // 0: keep until a reset
}

// negotiateEphemeral runs one exchange through dial (the tunnel).
func negotiateEphemeral(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), parentPub []byte) (*ephemeralResult, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}

	// EphemeralPeerRequestV1 { 1: wg_parent_pubkey, 2: wg_ephemeral_peer_pubkey,
	//   3: PostQuantumRequestV1 { 1: repeated KemPubkeyV1 { 1: algorithm_name, 2: key_data } } }
	kem := pbBytes(nil, 1, []byte(kemMLKEM1024))
	kem = pbBytes(kem, 2, dk.EncapsulationKey().Bytes())
	pq := pbBytes(nil, 1, kem)
	req := pbBytes(nil, 1, parentPub)
	req = pbBytes(req, 2, eph.PublicKey().Bytes())
	req = pbBytes(req, 3, pq)

	resp, err := grpcCall(ctx, dial, req)
	if err != nil {
		return nil, err
	}
	// EphemeralPeerResponseV1 { 1: PostQuantumResponseV1 { 1: repeated bytes ciphertexts } }
	pqResp, ok := pbField(resp, 1)
	if !ok {
		return nil, errors.New("ephemeral peer: answer without post-quantum part")
	}
	cts := pbFields(pqResp, 1)
	if len(cts) != 1 {
		return nil, fmt.Errorf("ephemeral peer: %d ciphertexts for 1 key", len(cts))
	}
	secret, err := dk.Decapsulate(cts[0])
	if err != nil {
		return nil, fmt.Errorf("ephemeral peer: ML-KEM: %w", err)
	}
	r := &ephemeralResult{kems: []string{kemMLKEM1024}}
	for i := range r.psk {
		r.psk[i] ^= secret[i] // XOR of all KEM secrets (one so far)
	}
	clear(secret)
	copy(r.privateKey[:], eph.Bytes())
	return r, nil
}

// grpcCall makes a unary gRPC call over HTTP/2 without TLS (the tunnel is
// the protection) and returns the response message.
func grpcCall(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), msg []byte) ([]byte, error) {
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return dial(ctx, "tcp", addr)
		},
	}
	defer tr.CloseIdleConnections()
	var lastErr error
	for _, path := range ephemeralPaths {
		body := make([]byte, 5+len(msg))
		binary.BigEndian.PutUint32(body[1:5], uint32(len(msg)))
		copy(body[5:], msg)
		hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ephemeralService+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		hreq.Header.Set("Content-Type", "application/grpc")
		hreq.Header.Set("TE", "trailers")
		res, err := tr.RoundTrip(hreq)
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%w (%v)", errNoEphemeralService, ctx.Err())
			}
			return nil, fmt.Errorf("%w: %v", errNoEphemeralService, err)
		}
		data, rerr := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		res.Body.Close()
		status := res.Trailer.Get("Grpc-Status")
		if status == "" {
			status = res.Header.Get("Grpc-Status")
		}
		gmsg := res.Trailer.Get("Grpc-Message") + res.Header.Get("Grpc-Message")
		switch {
		case rerr != nil:
			lastErr = rerr
		case res.StatusCode != http.StatusOK:
			lastErr = fmt.Errorf("ephemeral peer: HTTP %d", res.StatusCode)
		case status == "12": // UNIMPLEMENTED: other path
			lastErr = fmt.Errorf("ephemeral peer: %s not implemented", path)
			continue
		case status != "" && status != "0":
			code, _ := strconv.Atoi(status)
			return nil, fmt.Errorf("ephemeral peer: server refused (gRPC status %d %s)", code, gmsg)
		case len(data) < 5:
			lastErr = errors.New("ephemeral peer: empty answer")
		default:
			n := int(binary.BigEndian.Uint32(data[1:5]))
			if data[0] != 0 || len(data) < 5+n {
				return nil, errors.New("ephemeral peer: malformed answer")
			}
			return data[5 : 5+n], nil
		}
	}
	return nil, lastErr
}

// --- minimal protobuf (length-delimited fields only) ---

func pbBytes(b []byte, field int, v []byte) []byte {
	b = binary.AppendUvarint(b, uint64(field)<<3|2)
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}

// pbFields returns every length-delimited value of a field.
func pbFields(b []byte, field int) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 {
			return out
		}
		b = b[n:]
		f, wt := int(key>>3), key&7
		switch wt {
		case 0:
			_, m := binary.Uvarint(b)
			if m <= 0 {
				return out
			}
			b = b[m:]
		case 1:
			if len(b) < 8 {
				return out
			}
			b = b[8:]
		case 5:
			if len(b) < 4 {
				return out
			}
			b = b[4:]
		case 2:
			l, m := binary.Uvarint(b)
			if m <= 0 || uint64(len(b)-m) < l {
				return out
			}
			v := b[m : m+int(l)]
			b = b[m+int(l):]
			if f == field {
				out = append(out, v)
			}
		default:
			return out
		}
	}
	return out
}

func pbField(b []byte, field int) ([]byte, bool) {
	if v := pbFields(b, field); len(v) > 0 {
		return v[len(v)-1], true
	}
	return nil, false
}

// uapiValue returns the first value of key in a UAPI dump.
func uapiValue(uapi, key string) string {
	for _, l := range strings.Split(uapi, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), key+"="); ok {
			return v
		}
	}
	return ""
}

// ephemeralTimeouts: 8 s, doubled per attempt, at most 48 s.
func ephemeralTimeout(attempt int) time.Duration {
	d := 8 * time.Second << attempt
	if d > 48*time.Second || d <= 0 {
		d = 48 * time.Second
	}
	return d
}

func hexKey(k []byte) string { return hex.EncodeToString(k) }

// AutoPQ: negotiate the post-quantum key automatically on WireGuard uplinks
// whose server offers it (Mullvad relays, detected by LooksLikeMullvad),
// without the per-uplink switch. Setting pq_auto (default on).
var AutoPQ atomic.Bool

func init() { AutoPQ.Store(true) }

// pqAutoGate: in automatic mode the uplink waits this long for the
// post-quantum key before it carries traffic classically.
var pqAutoGate = 30 * time.Second

// mullvadNet: Mullvad assigns tunnel addresses from 10.64.0.0/10 and puts
// its resolver/configuration service at 10.64.0.1.
var mullvadNet = netip.MustParsePrefix("10.64.0.0/10")

// LooksLikeMullvad: the uplink is (very likely) a Mullvad relay – tunnel
// address in 10.64.0.0/10 or DNS 10.64.0.1. Only then is the ephemeral peer
// service probed, so other providers never see a request for it.
func LooksLikeMullvad(conf string, localIP netip.Addr) bool {
	if localIP.Is4() && mullvadNet.Contains(localIP) {
		return true
	}
	if wgquick.Is(conf) {
		if f, err := wgquick.Parse(conf); err == nil {
			for _, d := range f.DNS {
				if d == netip.MustParseAddr("10.64.0.1") {
					return true
				}
			}
		}
	}
	return false
}

// ephemeralState is the post-quantum state of a WireGuard uplink.
type ephemeralState struct {
	auto     bool        // automatic (not required): classic after the gate or when not offered
	since    time.Time   // start, for the gate
	released atomic.Bool // auto: carrying traffic classically
	ready    atomic.Bool
	parent   string              // device private key (hex) from the configuration
	psk      string              // preshared key (hex) from the configuration (zeros: none)
	own      *pskservice.Service // a MPVPN box's preshared-key service instead of Mullvad's
	peer     string              // server public key (hex)
	kems     atomic.Value
	lastErr  atomic.Value
	again    chan struct{} // renegotiate (after a reset)
	stop     chan struct{}
	stopOnce sync.Once
	count    atomic.Int32
}

// startPQ begins the negotiation loop. Until it succeeds the uplink counts as
// not ready (health probes fail), so no traffic uses a classic-only tunnel.
func (u *WGUplink) startPQ(own *pskservice.Service) {
	cur, _ := u.dev.IpcGet()
	st := &ephemeralState{own: own, psk: uapiValue(cur, "preshared_key"), parent: uapiValue(cur, "private_key"), peer: uapiValue(cur, "public_key"), again: make(chan struct{}, 1), stop: make(chan struct{})}
	u.pq = st
	go u.pqLoop(st)
}

func (u *WGUplink) stopPQ() {
	if u.pq != nil {
		u.pq.stopOnce.Do(func() { close(u.pq.stop) })
	}
}

// pqReady: classic uplinks are always ready; PQ uplinks after a negotiation;
// automatic ones also once the gate passed or the server offers no PQ.
func (u *WGUplink) pqReady() bool {
	st := u.pq
	if st == nil || st.ready.Load() {
		return true
	}
	if st.auto && (st.released.Load() || time.Since(st.since) > pqAutoGate) {
		if !st.released.Swap(true) {
			slog.Warn("wireguard: no post-quantum key yet – uplink carries traffic classically, negotiation continues", "uplink", u.name)
		}
		return true
	}
	return false
}

// startPQAuto: like startPQ, but the uplink is not held back for good.
func (u *WGUplink) startPQAuto() {
	cur, _ := u.dev.IpcGet()
	st := &ephemeralState{auto: true, since: time.Now(), parent: uapiValue(cur, "private_key"), peer: uapiValue(cur, "public_key"), again: make(chan struct{}, 1), stop: make(chan struct{})}
	u.pq = st
	slog.Info("wireguard: Mullvad relay detected – negotiating the post-quantum key automatically", "uplink", u.name)
	go u.pqLoop(st)
}

// startPQOwn: the server is a MPVPN box with a preshared-key service. The
// uplink works with the static PSK of its file right away (already safe
// against later decryption) and switches when the first key arrives.
func (u *WGUplink) startPQOwn(own *pskservice.Service) {
	cur, _ := u.dev.IpcGet()
	st := &ephemeralState{auto: true, own: own, since: time.Now(), psk: uapiValue(cur, "preshared_key"), parent: uapiValue(cur, "private_key"), peer: uapiValue(cur, "public_key"), again: make(chan struct{}, 1), stop: make(chan struct{})}
	st.released.Store(true)
	u.pq = st
	slog.Info("wireguard: MPVPN box with preshared-key service – fetching fresh keys", "uplink", u.name)
	go u.pqLoop(st)
}

// fetchOwn runs one exchange with a MPVPN box.
func fetchOwn(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error), st *ephemeralState, k *ecdh.PrivateKey) (*ephemeralResult, error) {
	static, err := hex.DecodeString(st.psk)
	if err != nil || len(static) != 32 || strings.Trim(st.psk, "0") == "" {
		return nil, errors.New("psk service: the file has no PresharedKey")
	}
	r, err := pskservice.Fetch(ctx, dial, *st.own, k, static)
	if err != nil {
		return nil, err
	}
	return &ephemeralResult{privateKey: r.PrivateKey, psk: r.PSK, kems: []string{"X25519MLKEM768"}, renew: r.Renew}, nil
}

// pqRetry: wait after failed attempts. A MPVPN box is asked less and less
// often (the static PSK protects meanwhile).
func (st *ephemeralState) pqRetry(attempt int) time.Duration {
	if st.own != nil {
		return min(5*time.Second<<min(attempt-1, 7), 10*time.Minute)
	}
	return time.Duration(min(attempt, 6)) * 5 * time.Second
}

func (u *WGUplink) pqLoop(st *ephemeralState) {
	parentPriv, err := hex.DecodeString(st.parent)
	if err != nil || len(parentPriv) != 32 || len(st.peer) != 64 {
		st.lastErr.Store("post-quantum: needs exactly one peer and a private key")
		return
	}
	k, err := ecdh.X25519().NewPrivateKey(parentPriv)
	if err != nil {
		st.lastErr.Store(err.Error())
		return
	}
	parentPub := k.PublicKey().Bytes()
	attempt := 0
	for {
		select {
		case <-st.stop:
			return
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), ephemeralTimeout(attempt))
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			n, err := u.stack()
			if err != nil {
				return nil, err
			}
			return n.DialContext(ctx, network, addr)
		}
		var res *ephemeralResult
		var err error
		if st.own != nil {
			res, err = fetchOwn(ctx, dial, st, k)
		} else {
			res, err = negotiateEphemeral(ctx, dial, parentPub)
		}
		cancel()
		if err == nil {
			err = u.dev.IpcSet("private_key=" + hexKey(res.privateKey[:]) + "\npublic_key=" + st.peer + "\nupdate_only=true\npreshared_key=" + hexKey(res.psk[:]) + "\n")
			clear(res.psk[:])
			clear(res.privateKey[:])
		}
		if err != nil {
			st.lastErr.Store(err.Error())
			if st.auto && attempt >= 2 && errors.Is(err, errNoEphemeralService) {
				// automatic mode: the server does not offer it – stay classic
				st.released.Store(true)
				st.lastErr.Store("server offers no post-quantum key exchange – classic WireGuard")
				slog.Info("wireguard: server offers no post-quantum key exchange – classic WireGuard", "uplink", u.name)
				return
			}
			slog.Warn("wireguard: post-quantum negotiation failed", "uplink", u.name, "error", err, "attempt", attempt+1)
			attempt++
			if !sleepOr(st.stop, st.pqRetry(attempt)) {
				return
			}
			continue
		}
		attempt = 0
		st.kems.Store(strings.Join(res.kems, "+"))
		st.lastErr.Store("")
		st.ready.Store(true)
		st.count.Add(1)
		slog.Info("wireguard: post-quantum pre-shared key active", "uplink", u.name, "kem", strings.Join(res.kems, "+"))
		u.Kick()
		var renew <-chan time.Time
		if res.renew > 0 {
			renew = time.After(res.renew)
		}
		select {
		case <-st.stop:
			return
		case <-st.again:
		case <-renew:
		}
	}
}

// pqReset goes back to the device key (and PSK) of the configuration and negotiates again: the
// relay may have dropped the ephemeral peer while the uplink was down.
func (u *WGUplink) pqReset() {
	st := u.pq
	if st == nil || !st.ready.Load() {
		return
	}
	st.ready.Store(false)
	psk := st.psk
	if st.own == nil || psk == "" {
		psk = strings.Repeat("0", 64)
	}
	_ = u.dev.IpcSet("private_key=" + st.parent + "\npublic_key=" + st.peer + "\nupdate_only=true\npreshared_key=" + psk + "\n")
	slog.Warn("wireguard: uplink down – back to the device key, negotiating the post-quantum key again", "uplink", u.name)
	select {
	case st.again <- struct{}{}:
	default:
	}
}

// Status describes the uplink for the admin UI.
func (u *WGUplink) Status() map[string]any {
	st := map[string]any{"type": "wireguard"}
	if u.amnezia {
		st["type"] = "amneziawg"
	}
	if t, ok := u.bind.(interface{ Transport() string }); ok {
		st["transport"] = t.Transport() // udp, https, shadowsocks, socks5
	}
	if c, ok := u.bind.(*chainBind); ok {
		st["transports"] = c.Transports()
		st["transport_switches"] = c.Switches()
	}
	// handshake health: seconds since the last completed handshake (-1: none yet)
	if hs := u.LastHandshake(); hs.IsZero() {
		st["handshake_age_s"] = -1
	} else {
		st["handshake_age_s"] = int(time.Since(hs).Seconds())
	}
	if u.pq == nil && u.pskKEM != "" {
		st["pq"], st["group"] = true, u.pskKEM
	} else if u.psk && (u.pq == nil || !u.pq.ready.Load()) {
		// a static PSK from the conf: post-quantum if the provider made it
		// with a PQ KEM – MPVPN cannot check that (own badge, not "PQ")
		st["psk"] = true
	}
	if u.pq != nil {
		st["pq_required"] = !u.pq.auto
		st["pq_auto"] = u.pq.auto
		st["pq"] = u.pq.ready.Load()
		if k, _ := u.pq.kems.Load().(string); k != "" && u.pq.ready.Load() {
			st["group"] = k
		} else {
			st["group"] = "–"
		}
		if e, _ := u.pq.lastErr.Load().(string); e != "" {
			st["error"] = e
		}
	}
	return st
}

func sleepOr(stop <-chan struct{}, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-stop:
		return false
	case <-t.C:
		return true
	}
}
