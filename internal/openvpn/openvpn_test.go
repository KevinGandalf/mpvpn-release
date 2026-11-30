package openvpn

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func profile(t *testing.T, extra string) string {
	t.Helper()
	ca, err := os.ReadFile("testdata/ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	return "client\ndev tun\nproto udp\nremote vpn.example.net 1194\nremote 192.0.2.7 443 tcp\nremote-random\nremote-cert-tls server\n" + extra + "\n<ca>\n" + string(ca) + "</ca>\n"
}

func staticKey(t *testing.T) string {
	b, err := os.ReadFile("testdata/static-key.txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseProfile(t *testing.T) {
	c, err := Parse(profile(t, "cipher AES-256-CBC\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\nauth SHA256\nauth-user-pass\nverb 3\nfoo-bar 1\n<auth-user-pass>\nalice\nsecret pass\n</auth-user-pass>\n<tls-crypt>\n"+staticKey(t)+"</tls-crypt>"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Remotes) != 2 || c.Remotes[0] != (Remote{"vpn.example.net", 1194, "udp"}) || c.Remotes[1] != (Remote{"192.0.2.7", 443, "tcp"}) || !c.RemoteRandom {
		t.Fatalf("remotes: %+v", c.Remotes)
	}
	if strings.Join(c.Ciphers, ",") != "AES-256-GCM,CHACHA20-POLY1305,AES-256-CBC" || c.Fallback != "AES-256-CBC" {
		t.Fatalf("ciphers: %v fallback %q (AEAD first, cipher only as fallback)", c.Ciphers, c.Fallback)
	}
	if c.Username != "alice" || c.Password != "secret pass" || c.TLSCrypt == nil || c.RemoteCertTLS != "server" {
		t.Fatalf("config: %+v", c)
	}
	if len(c.Unsupported) != 1 || c.Unsupported[0] != "foo-bar" {
		t.Fatalf("unsupported: %v", c.Unsupported)
	}
	if !IsProfile(profile(t, "")) || IsProfile("[Interface]\nPrivateKey = x\n[Peer]\nEndpoint = 1.2.3.4:51820\n") {
		t.Fatal("IsProfile")
	}
}

func TestParseRefusesUnsafeOrUnsupported(t *testing.T) {
	for _, extra := range []string{
		"comp-lzo yes", "compress lz4", "secret static.key", "dev-type tap", "tls-crypt-v2", "auth-user-pass creds.txt",
		"data-ciphers BF-CBC:DES-EDE3-CBC", "auth-user-pass", // no credentials
	} {
		if _, err := Parse(profile(t, "<cert>\nx\n</cert>\n"+extra)); err == nil {
			t.Errorf("%q accepted", extra)
		}
	}
	if _, err := Parse("client\nremote a 1\nauth-user-pass\n<auth-user-pass>\nu\np\n</auth-user-pass>"); err == nil || !strings.Contains(err.Error(), "<ca>") {
		t.Errorf("missing CA: %v", err)
	}
	// comp-lzo no / compress stub only set framing and are fine
	if _, err := Parse(profile(t, "comp-lzo no\ncompress stub-v2\n<auth-user-pass>\nu\np\n</auth-user-pass>")); err != nil {
		t.Errorf("comp-lzo no: %v", err)
	}
}

// Provider profiles often say "cipher AES-256-CBC" without data-ciphers:
// OpenVPN 2.6 still negotiates AES-GCM with the server, so must we.
func TestCipherFallbackDoesNotLimitNegotiation(t *testing.T) {
	c, err := Parse(profile(t, "cipher AES-256-CBC\nauth SHA512\n<auth-user-pass>\nu\np\n</auth-user-pass>"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Ciphers, ",") != "AES-256-GCM,AES-128-GCM,CHACHA20-POLY1305,AES-256-CBC" || c.Fallback != "AES-256-CBC" {
		t.Fatalf("ciphers: %v fallback %q", c.Ciphers, c.Fallback)
	}
	if _, err := Parse(profile(t, "cipher BF-CBC\n<auth-user-pass>\nu\np\n</auth-user-pass>")); err == nil {
		t.Fatal("BF-CBC accepted")
	}
}

func TestCBCDataChannel(t *testing.T) {
	var km keyMaterial
	for i := range km {
		km[i] = byte(i*13 + 1)
	}
	for _, auth := range []string{"SHA1", "SHA256", "SHA512"} {
		client, err := newDataKeys("AES-256-CBC", auth, &km, 2)
		if err != nil {
			t.Fatal(err)
		}
		// the server: send with set 1, receive with set 0
		ek, em := km.set(1)
		dk, dm := km.set(0)
		sc, err := newCBCKeys("AES-256-CBC", auth, ek, em, dk, dm)
		if err != nil {
			t.Fatal(err)
		}
		server := &dataKeys{keyID: 2, cbc: sc, sendID: 1}
		for _, peer := range []int32{7, -1} {
			for _, n := range []int{0, 11, 12, 16, 1400} {
				payload := bytes.Repeat([]byte{0xab}, n)
				pkt, err := client.seal(peer, payload)
				if err != nil {
					t.Fatal(err)
				}
				got, err := server.open(pkt)
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("%s peer %d len %d: %v", auth, peer, n, err)
				}
				if _, err := server.open(pkt); err == nil {
					t.Fatal("replay accepted")
				}
				pkt[len(pkt)-1] ^= 1
				if _, err := server.open(pkt); err == nil {
					t.Fatal("tampered packet accepted")
				}
			}
		}
		back, _ := server.seal(-1, pingPayload)
		if p, err := client.open(back); err != nil || !isPing(p) {
			t.Fatalf("server to client: %v", err)
		}
	}
}

func TestWrappersRoundTrip(t *testing.T) {
	k, err := ParseStaticKey(staticKey(t))
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := newCryptWrap(k, true)
	cb, _ := newCryptWrap(k, false)
	aa, _ := newAuthWrap(k, 1, "SHA256")
	ab, _ := newAuthWrap(k, 0, "SHA256")
	for name, pair := range map[string][2]wrapper{"plain": {plainWrap{}, plainWrap{}}, "tls-crypt": {ca, cb}, "tls-auth": {aa, ab}} {
		p := &ctrlPacket{op: opControlV1, keyID: 2, session: sessionID{1, 2, 3}, acks: []uint32{7, 9}, remote: sessionID{9}, id: 42, payload: []byte("client hello")}
		b := pair[0].wrap(p)
		if name != "plain" && bytes.Contains(b, []byte("client hello")) == (name == "tls-crypt") {
			t.Errorf("%s: payload visibility wrong", name)
		}
		q, err := pair[1].unwrap(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if q.op != p.op || q.keyID != 2 || q.session != p.session || q.remote != p.remote || q.id != 42 || len(q.acks) != 2 || string(q.payload) != "client hello" {
			t.Fatalf("%s: %+v", name, q)
		}
		if name != "plain" {
			if _, err := pair[1].unwrap(b); err == nil {
				t.Errorf("%s: replay accepted", name)
			}
			b2 := pair[0].wrap(p)
			b2[len(b2)-1] ^= 1
			if _, err := pair[1].unwrap(b2); err == nil {
				t.Errorf("%s: tampered packet accepted", name)
			}
			// the same side cannot read its own packets (directions differ)
			if _, err := pair[0].unwrap(pair[0].wrap(p)); err == nil {
				t.Errorf("%s: key directions are not separated", name)
			}
		}
	}
	ack := &ctrlPacket{op: opAckV1, acks: []uint32{1}, remote: sessionID{5}}
	q, err := plainWrap{}.unwrap(plainWrap{}.wrap(ack))
	if err != nil || q.op != opAckV1 || q.acks[0] != 1 || len(q.payload) != 0 {
		t.Fatalf("ack: %+v %v", q, err)
	}
}

func TestReplayWindow(t *testing.T) {
	r := &replay{}
	for _, c := range []struct {
		id uint32
		ok bool
	}{{1, true}, {3, true}, {2, true}, {2, false}, {0, false}, {200, true}, {3, false}, {150, true}, {199, true}, {201, true}} {
		if got := r.accept(c.id); got != c.ok {
			t.Errorf("accept(%d) = %v, want %v", c.id, got, c.ok)
		}
	}
}

func TestDataChannelRoundTrip(t *testing.T) {
	var km keyMaterial
	for i := range km {
		km[i] = byte(i * 7)
	}
	for _, name := range []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"} {
		client, err := newDataKeys(name, "SHA256", &km, 3)
		if err != nil {
			t.Fatal(err)
		}
		// the server is the mirror image: send with set 1, receive with set 0
		server := &dataKeys{keyID: 3, sendID: 1}
		server.enc, _ = newAEAD(name, km[128:192])
		server.dec, _ = newAEAD(name, km[0:64])
		copy(server.encIV[:], km[192:200])
		copy(server.decIV[:], km[64:72])
		for _, peer := range []int32{5, -1} {
			pkt, err := client.seal(peer, []byte("ip packet"))
			if err != nil {
				t.Fatal(err)
			}
			if pkt[0]&7 != 3 {
				t.Fatal("key id")
			}
			if peer >= 0 && (pkt[0]>>3 != opDataV2 || pkt[3] != 5) || peer < 0 && pkt[0]>>3 != opDataV1 {
				t.Fatalf("%s header %x", name, pkt[:4])
			}
			plain, err := server.open(pkt)
			if err != nil || string(plain) != "ip packet" {
				t.Fatalf("%s: %q %v", name, plain, err)
			}
			if _, err := server.open(pkt); err == nil {
				t.Fatalf("%s: replayed data packet accepted", name)
			}
		}
		back, _ := server.seal(5, pingPayload)
		if p, err := client.open(back); err != nil || !isPing(p) {
			t.Fatalf("%s: server to client: %v", name, err)
		}
	}
}

func TestPRFLength(t *testing.T) {
	a := prf([]byte("secret"), "label", []byte("seed"), 256)
	b := prf([]byte("secret"), "label", []byte("seed"), 48)
	if len(a) != 256 || !bytes.Equal(a[:48], b) || bytes.Equal(a[:16], a[16:32]) {
		t.Fatal("prf output")
	}
}

func TestTLSGroups(t *testing.T) {
	c, err := Parse(profile(t, "tls-groups X25519MLKEM768:X25519:brainpoolP256r1\n<auth-user-pass>\nu\np\n</auth-user-pass>"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.TLSGroups) != 2 || !IsPQ(c.TLSGroups[0]) || IsPQ(c.TLSGroups[1]) || GroupName(c.TLSGroups[0]) != "X25519MLKEM768" {
		t.Fatalf("groups: %v", c.TLSGroups)
	}
	if len(c.Unsupported) != 1 || !strings.Contains(c.Unsupported[0], "brainpoolP256r1") {
		t.Fatalf("unsupported: %v", c.Unsupported)
	}
	s := &Session{cfg: c, opts: Options{RequirePQ: true}}
	tc, err := s.tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(tc.CurvePreferences) != 1 || !IsPQ(tc.CurvePreferences[0]) || tc.MinVersion != 0x0304 {
		t.Fatalf("require PQ: %v %x", tc.CurvePreferences, tc.MinVersion)
	}
}

func TestParseTLSCryptV2AndProxy(t *testing.T) {
	v2, err := os.ReadFile("testdata/tls-crypt-v2-client.txt")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(profile(t, "<tls-crypt-v2>\n"+string(v2)+"</tls-crypt-v2>\n<auth-user-pass>\nu\np\n</auth-user-pass>"))
	if err != nil {
		t.Fatal(err)
	}
	if c.TLSCryptV2 == nil || len(c.TLSCryptV2.WKc) < 34 {
		t.Fatalf("tls-crypt-v2: %+v", c.TLSCryptV2)
	}
	w, err := newWrapper(c)
	if err != nil {
		t.Fatal(err)
	}
	reset := w.wrap(&ctrlPacket{op: opHardResetClientV3, id: 0})
	if !bytes.HasSuffix(reset, c.TLSCryptV2.WKc) || reset[0]>>3 != opHardResetClientV3 {
		t.Fatal("V3 reset must carry the wrapped client key")
	}
	if ctl := w.wrap(&ctrlPacket{op: opControlV1, id: 1}); bytes.HasSuffix(ctl, c.TLSCryptV2.WKc) {
		t.Fatal("ordinary control packets must not carry the wrapped key")
	}
	// proxies: TCP only, inline credentials
	tcp := strings.Replace(profile(t, ""), "proto udp\nremote vpn.example.net 1194\n", "proto tcp\nremote vpn.example.net 443\n", 1)
	tcp = strings.Replace(tcp, "remote 192.0.2.7 443 tcp\n", "", 1)
	c, err = Parse(tcp + "http-proxy proxy.lan 3128 [inline]\n<http-proxy-user-pass>\nbob\nsecret\n</http-proxy-user-pass>\n<auth-user-pass>\nu\np\n</auth-user-pass>\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Proxy == nil || c.Proxy.Type != "http" || c.Proxy.Port != 3128 || c.Proxy.User != "bob" || c.Proxy.Pass != "secret" {
		t.Fatalf("proxy: %+v", c.Proxy)
	}
	if _, err := Parse(profile(t, "socks-proxy 10.0.0.1\n<auth-user-pass>\nu\np\n</auth-user-pass>")); err == nil || !strings.Contains(err.Error(), "tcp") {
		t.Fatalf("proxy with UDP remote: %v", err)
	}
}
