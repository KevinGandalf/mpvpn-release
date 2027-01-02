package tgproxy

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDC plays Telegram: it undoes the obfuscation and echoes in upper case.
type fakeDC struct {
	mu   sync.Mutex
	dst  []netip.AddrPort
	dcs  []int16
	tags [][4]byte
	fail bool
	deaf bool // accepts and never reads
}

func (f *fakeDC) dial(_ netip.Addr, dst netip.AddrPort) (net.Conn, func(), error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return nil, nil, errors.New("no tunnel")
	}
	f.dst = append(f.dst, dst)
	a, b := net.Pipe()
	if f.deaf {
		return a, func() {}, nil
	}
	go func() {
		defer b.Close()
		dc, tag, dec, enc, err := acceptInit(b, nil)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.dcs, f.tags = append(f.dcs, dc), append(f.tags, tag)
		f.mu.Unlock()
		c := &cryptConn{b, dec, enc}
		buf := make([]byte, 64<<10)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			if _, err := c.Write(bytes.ToUpper(buf[:n])); err != nil {
				return
			}
		}
	}()
	return a, func() {}, nil
}

// appInit is what a Telegram app sends first to an MTProto proxy.
func appInit(key []byte, dc int16) ([]byte, *cryptConn) {
	b := make([]byte, initLen)
	_, _ = rand.Read(b)
	b[0] = 1
	copy(b[56:], []byte{0xee, 0xee, 0xee, 0xee})
	binary.LittleEndian.PutUint16(b[60:], uint16(dc))
	enc, dec := ciphers(b, key)
	hidden := make([]byte, initLen)
	enc.XORKeyStream(hidden, b)
	copy(b[56:], hidden[56:])
	return b, &cryptConn{dec: dec, enc: enc}
}

func TestAllowed(t *testing.T) {
	for a, want := range map[string]bool{
		"149.154.167.51:443": true, "91.108.4.1:5222": true, "91.105.193.9:80": true,
		"149.154.167.51:22": false, "149.154.176.1:443": false, "192.168.1.1:443": false, "1.1.1.1:443": false,
		"[2001:67c:4e8:f002::a]:443": false, "127.0.0.1:443": false,
	} {
		if Allowed(netip.MustParseAddrPort(a)) != want {
			t.Errorf("%s: want %v", a, want)
		}
	}
	for n, a := range dcAddrs {
		if !Allowed(a) {
			t.Errorf("dc %d not allowed", n)
		}
	}
}

// The vectors of the protocol description.
func TestBridgeVector(t *testing.T) {
	key := make([]byte, 16)
	for i := range key {
		key[i] = byte(i)
	}
	if got := Bridge(key, "proxy.example.com", "dobry-cola-super-app"); got != "hHz99Xs93EN1j91G9gpNepXwGNNt5YdAFkEVk_LlqdQ" {
		t.Error(got)
	}
	if got := WebLink("a.example", "abc", key); got != "tg://webproxy?server=a.example%2Fabc&secret=cAABAgMEBQYHCAkKCwwNDg8" {
		t.Error(got)
	}
	for range 50 {
		if p := NewPath(); !ValidPath(p) || len(p) != 16 {
			t.Fatal(p)
		}
	}
}

func socksAsk(t *testing.T, port int, req []byte) (net.Conn, []byte) {
	t.Helper()
	c, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write([]byte{5, 1, 0})
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil {
		return c, nil
	}
	_, _ = c.Write(req)
	b = make([]byte, 10)
	n, _ := io.ReadFull(c, b)
	return c, b[:n]
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestSocks(t *testing.T) {
	var dst netip.AddrPort
	s := NewSocks(func(_ netip.Addr, d netip.AddrPort) (net.Conn, func(), error) {
		dst = d
		a, b := net.Pipe()
		go func() { _, _ = io.Copy(b, b) }()
		return a, func() {}, nil
	})
	defer s.Close()
	o := SocksOptions{Enabled: true, Port: freePort(t), LAN: true}
	if err := s.Apply(o); err != nil {
		t.Fatal(err)
	}
	ask := func(req ...byte) byte {
		_, r := socksAsk(t, o.Port, req)
		if len(r) < 2 {
			return 0xff
		}
		return r[1]
	}
	if r := ask(5, 1, 0, 1, 192, 168, 1, 1, 1, 187); r != repRefused {
		t.Errorf("private address: %d", r)
	}
	if r := ask(5, 1, 0, 3, 5, 'a', '.', 'c', 'o', 'm', 1, 187); r != repRefused {
		t.Errorf("name: %d", r)
	}
	if r := ask(5, 3, 0, 1, 149, 154, 167, 51, 1, 187); r != repCommand {
		t.Errorf("udp: %d", r)
	}
	if r := ask(append(append([]byte{5, 1, 0, 4}, netip.MustParseAddr("2001:67c:4e8:f002::a").AsSlice()...), 1, 187)...); r != repRefused {
		t.Errorf("ipv6: %d", r)
	}
	c, r := socksAsk(t, o.Port, []byte{5, 1, 0, 1, 149, 154, 167, 51, 1, 187})
	if len(r) != 10 || r[1] != repOK || dst.String() != "149.154.167.51:443" {
		t.Fatal(r, dst)
	}
	_, _ = c.Write([]byte("hello"))
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
		t.Fatal(string(b), err)
	}
	// another tunnel choice ends what runs over the old one
	o.Pool = "other"
	_ = s.Apply(o)
	if _, err := c.Read(b); err == nil {
		t.Error("connection survived a change of the tunnels")
	}
	// without the LAN only tunnel devices get in
	o.LAN = false
	o.Tunnel = netip.MustParsePrefix("10.255.78.1/24")
	_ = s.Apply(o)
	if r := ask(5, 1, 0, 1, 149, 154, 167, 51, 1, 187); r != 0xff {
		t.Errorf("LAN client served: %d", r)
	}
}

const testHost = "proxy.example.com"

type webTest struct {
	t    *testing.T
	w    *Web
	dc   *fakeDC
	srv  *httptest.Server
	path string
	key  []byte
	site int
}

func newWebTest(t *testing.T) *webTest {
	x := &webTest{t: t, dc: &fakeDC{}, path: NewPath(), key: make([]byte, 16)}
	_, _ = rand.Read(x.key)
	x.w = NewWeb(x.dc.dial)
	x.apply(Access{Name: "anna", Key: x.key})
	x.srv = httptest.NewUnstartedServer(x.w.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		x.site++
		_, _ = io.WriteString(w, "site")
	}), func(w http.ResponseWriter, r *http.Request) { http.Error(w, "nope", 404) }))
	x.srv.EnableHTTP2 = true
	x.srv.StartTLS()
	t.Cleanup(func() { x.w.Close(); x.srv.Close() })
	return x
}

func (x *webTest) apply(a ...Access) {
	x.w.Apply(WebOptions{Enabled: true, Host: testHost, Path: x.path, Access: a})
}

func (x *webTest) do(method, path, token string, body []byte, hdr ...string) (*http.Response, []byte) {
	x.t.Helper()
	r, _ := http.NewRequest(method, x.srv.URL+path, bytes.NewReader(body))
	r.Host = testHost
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/octet-stream")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := x.srv.Client().Do(r)
	if err != nil {
		x.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, b
}

var bootRE = regexp.MustCompile(`BOOT = '([A-Za-z0-9_-]{43})'`)

func (x *webTest) boot() string {
	x.t.Helper()
	res, b := x.do("GET", "/"+x.path+"/?bridge="+Bridge(x.key, testHost, x.path), "", nil)
	m := bootRE.FindSubmatch(b)
	if res.StatusCode != 200 || m == nil || strings.Contains(string(b), "{{") {
		x.t.Fatalf("bridge page: %d %s", res.StatusCode, b)
	}
	return string(m[1])
}

func (x *webTest) session() string {
	x.t.Helper()
	res, b := x.do("POST", "/"+x.path+"/api/v1/session", x.boot(), appendFrame(nil, fHello, 0, []byte{1}))
	if res.StatusCode != 200 || !bytes.Equal(b, appendFrame(nil, fWelcome, 0, nil)) {
		x.t.Fatal(res.Status, b)
	}
	return res.Header.Get("X-Session-Token")
}

func (x *webTest) up(s string, seq int, body []byte) int {
	res, _ := x.do("POST", "/"+x.path+"/api/v1/up", s, body, "X-Up-Seq", strconv.Itoa(seq))
	if res.StatusCode == 204 && res.Header.Get("X-Up-Ack") != strconv.Itoa(seq) {
		x.t.Error("wrong ack")
	}
	return res.StatusCode
}

func (x *webTest) down(s string, cursor int) (int, int, []byte) {
	res, b := x.do("POST", "/"+x.path+"/api/v1/down", s, nil, "X-Down-Cursor", strconv.Itoa(cursor))
	n, _ := strconv.Atoi(res.Header.Get("X-Down-Cursor"))
	return res.StatusCode, n, b
}

// split is the app's view of a batch: server frames by kind.
func split(t *testing.T, b []byte) (data []byte, closed []uint32, credit int) {
	for len(b) > 0 {
		h, n := binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:])
		p := b[8 : 8+n]
		switch h >> 24 {
		case fData:
			data = append(data, p...)
		case fClose:
			closed = append(closed, h&0xffffff)
		case fWindow:
			credit += int(binary.BigEndian.Uint32(p))
		default:
			t.Fatalf("frame %x", h)
		}
		b = b[8+n:]
	}
	return
}

func TestWebSession(t *testing.T) {
	x := newWebTest(t)
	s := x.session()
	init, c := appInit(x.key, -2)
	msg := []byte("hello telegram")
	c.enc.XORKeyStream(msg, msg)
	body := appendFrame(nil, fOpen, 7, nil)
	body = appendFrame(body, fData, 7, init)
	body = appendFrame(body, fData, 7, msg)
	if r := x.up(s, 1, body); r != 204 {
		t.Fatal(r)
	}
	if r := x.up(s, 1, body); r != 204 { // the answer got lost
		t.Fatal("repetition:", r)
	}
	code, cur, b := x.down(s, 0)
	if code != 200 || cur != 1 {
		t.Fatal(code, cur)
	}
	if _, _, again := x.down(s, 0); !bytes.Equal(again, b) {
		t.Error("a repeated poll must give the same batch")
	}
	data, _, _ := split(t, b)
	c.dec.XORKeyStream(data, data)
	if string(data) != "HELLO TELEGRAM" {
		t.Fatalf("%q", data)
	}
	if x.dc.dst[0] != dcAddrs[2] || x.dc.dcs[0] != -2 || x.dc.tags[0] != [4]byte{0xee, 0xee, 0xee, 0xee} {
		t.Error(x.dc.dst, x.dc.dcs, x.dc.tags)
	}
	// unknown data centre and wrong key: only this stream ends
	bad, _ := appInit(x.key, 77)
	wrong, _ := appInit(make([]byte, 16), 2)
	body = appendFrame(appendFrame(nil, fOpen, 8, nil), fData, 8, bad)
	body = appendFrame(appendFrame(body, fOpen, 9, nil), fData, 9, wrong)
	if r := x.up(s, 2, body); r != 204 {
		t.Fatal(r)
	}
	closed := map[uint32]bool{}
	for len(closed) < 2 {
		code, next, b := x.down(s, cur)
		if code != 200 {
			t.Fatal(code)
		}
		cur = next
		_, ids, _ := split(t, b)
		for _, id := range ids {
			closed[id] = true
		}
	}
	if !closed[8] || !closed[9] || len(x.dc.dst) != 1 {
		t.Error(closed, x.dc.dst)
	}
	// late data for a closed stream is ignored, reusing its number is not
	if r := x.up(s, 3, appendFrame(nil, fData, 8, []byte("x"))); r != 204 {
		t.Error(r)
	}
	if r := x.up(s, 4, appendFrame(nil, fOpen, 8, nil)); r != 404 {
		t.Error("reused stream:", r)
	}
	if r := x.up(s, 4, appendFrame(nil, fOpen, 10, nil)); r != 404 {
		t.Error("session survived a protocol error")
	}
}

// Bulk data: nothing lost or reordered, credit comes back, backpressure holds.
func TestWebBulk(t *testing.T) {
	x := newWebTest(t)
	s := x.session()
	init, c := appInit(x.key, 4)
	const total = 12 << 20
	src := bytes.Repeat([]byte("abcdefghijklmnopqrstuvwxyz012345"), total/32)
	want := bytes.ToUpper(src)
	var mu sync.Mutex
	cond := sync.NewCond(&mu)
	credit, grant, finished := window-initLen, 0, false
	done := make(chan struct{})
	go func() {
		defer close(done)
		seq := 1
		if r := x.up(s, seq, appendFrame(appendFrame(nil, fOpen, 1, nil), fData, 1, init)); r != 204 {
			t.Error(r)
			return
		}
		for off := 0; ; {
			mu.Lock()
			for (off == total || credit < dataChunk) && grant < 1<<20 && !finished {
				cond.Wait()
			}
			if finished {
				mu.Unlock()
				return
			}
			var body []byte
			if grant > 0 {
				body = appendFrame(body, fWindow, 1, binary.BigEndian.AppendUint32(nil, uint32(grant)))
				grant = 0
			}
			for credit >= dataChunk && off < total && len(body) < 1<<20 {
				p := bytes.Clone(src[off : off+dataChunk])
				c.enc.XORKeyStream(p, p)
				body = appendFrame(body, fData, 1, p)
				off += dataChunk
				credit -= dataChunk
			}
			mu.Unlock()
			seq++
			for {
				r := x.up(s, seq, body)
				if r == 204 {
					break
				}
				if r != 503 {
					t.Error(r)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()
	var got []byte
	for cur := 0; len(got) < total; {
		code, next, b := x.down(s, cur)
		if code != 200 {
			t.Fatal(code, len(got))
		}
		cur = next
		data, closed, cr := split(t, b)
		if len(closed) > 0 {
			t.Fatal("closed after", len(got))
		}
		c.dec.XORKeyStream(data, data)
		got = append(got, data...)
		mu.Lock()
		credit += cr
		grant += len(data)
		finished = len(got) == total
		cond.Broadcast()
		mu.Unlock()
	}
	<-done
	if !bytes.Equal(got, want) {
		t.Error("data differs")
	}
	if code, _ := x.do("DELETE", "/"+x.path+"/api/v1/session", s, nil); code.StatusCode != 204 {
		t.Error(code.Status)
	}
	time.Sleep(50 * time.Millisecond)
	if q, n := x.w.queued.Load(), x.w.streams.Load(); q != 0 || n != 0 {
		t.Error("left over:", q, n)
	}
}

func TestWebNewestPollWins(t *testing.T) {
	x := newWebTest(t)
	s := x.session()
	first := make(chan int)
	go func() { c, _, _ := x.down(s, 0); first <- c }()
	time.Sleep(100 * time.Millisecond)
	second := make(chan int)
	go func() { c, _, _ := x.down(s, 0); second <- c }()
	if c := <-first; c != 204 {
		t.Error(c)
	}
	x.dc.fail = true
	init, _ := appInit(x.key, 2)
	x.up(s, 1, appendFrame(appendFrame(nil, fOpen, 1, nil), fData, 1, init))
	if c := <-second; c != 200 {
		t.Error(c)
	}
}

// Everyone without a credential must see the website, and real but useless
// credentials must not reach it.
func TestWebCamouflage(t *testing.T) {
	x := newWebTest(t)
	good := Bridge(x.key, testHost, x.path)
	for _, p := range []string{"/", "/" + x.path, "/" + x.path + "/", "/" + x.path + "/?bridge=" + strings.Repeat("A", 43), "/" + x.path + "/api/v1/session", "/" + x.path + "/api/v1/down"} {
		n := x.site
		if _, b := x.do("GET", p, "", nil); string(b) != "site" || x.site != n+1 {
			t.Errorf("%s: %s", p, b)
		}
		if _, b := x.do("POST", p, strings.Repeat("B", 43), []byte("x")); string(b) != "site" {
			t.Errorf("POST %s: %s", p, b)
		}
	}
	n := x.site
	s, boot := x.session(), x.boot()
	for i, f := range []func() int{
		func() int { r, _ := x.do("GET", "/?bridge="+good, "", nil); return r.StatusCode },
		func() int { r, _ := x.do("POST", "/"+x.path+"/?bridge="+good, "", nil); return r.StatusCode },
		func() int { r, _ := x.do("GET", "/"+x.path+"/?bridge="+good+"&a=1", "", nil); return r.StatusCode },
		func() int { r, _ := x.do("GET", "/", s, nil); return r.StatusCode },
		func() int { r, _ := x.do("POST", "/"+x.path+"/api/v1/up", boot, nil); return r.StatusCode },
		func() int { r, _ := x.do("POST", "/"+x.path+"/api/v1/session", s, nil); return r.StatusCode },
		func() int {
			r, _ := x.do("POST", "/"+x.path+"/api/v1/session", boot, appendFrame(nil, fOpen, 1, nil))
			return r.StatusCode
		},
	} {
		if c := f(); c != 404 || x.site != n {
			t.Errorf("case %d: %d", i, c)
		}
	}
	// a repeated creation gives the same session
	hello := appendFrame(nil, fHello, 0, []byte{1})
	a, _ := x.do("POST", "/"+x.path+"/api/v1/session", boot, hello)
	b, _ := x.do("POST", "/"+x.path+"/api/v1/session", boot, hello)
	if a.Header.Get("X-Session-Token") == "" || a.Header.Get("X-Session-Token") != b.Header.Get("X-Session-Token") {
		t.Error("creation is not repeatable")
	}
}

func TestWebRevoke(t *testing.T) {
	x := newWebTest(t)
	s, boot := x.session(), x.boot()
	poll := make(chan int)
	go func() { c, _, _ := x.down(s, 0); poll <- c }()
	time.Sleep(50 * time.Millisecond)
	other := make([]byte, 16)
	x.apply(Access{Name: "anna", Key: x.key}, Access{Name: "ben", Key: other})
	select {
	case <-poll:
		t.Fatal("an unrelated change ended the session")
	case <-time.After(50 * time.Millisecond):
	}
	x.apply(Access{Name: "ben", Key: other})
	if c := <-poll; c != 404 {
		t.Error(c)
	}
	if r, _ := x.do("POST", "/"+x.path+"/api/v1/session", boot, appendFrame(nil, fHello, 0, []byte{1})); r.StatusCode != 404 {
		t.Error("page of a removed access still works")
	}
	if _, b := x.do("GET", "/"+x.path+"/?bridge="+Bridge(x.key, testHost, x.path), "", nil); string(b) != "site" {
		t.Error("removed access still known")
	}
	// expired
	x.apply(Access{Name: "anna", Key: x.key, Expires: time.Now().Add(-time.Minute)})
	if r, _ := x.do("GET", "/"+x.path+"/?bridge="+Bridge(x.key, testHost, x.path), "", nil); r.StatusCode != 404 {
		t.Error("expired access:", r.StatusCode)
	}
}

func TestWebLimits(t *testing.T) {
	x := newWebTest(t)
	first := x.session()
	for range maxAccessSessions {
		x.session()
	}
	if len(x.w.sessions) != maxAccessSessions {
		t.Error(len(x.w.sessions))
	}
	if c, _, _ := x.down(first, 0); c != 404 {
		t.Error("the longest silent session should have gone")
	}
	s := x.session()
	var body []byte
	for i := range maxStreams + 1 {
		body = appendFrame(body, fOpen, uint32(i+1), nil)
	}
	if r := x.up(s, 1, body); r != 204 {
		t.Fatal(r)
	}
	_, _, b := x.down(s, 0)
	if _, closed, _ := split(t, b); len(closed) != 1 || closed[0] != maxStreams+1 {
		t.Error(closed)
	}
	// more than the credit: protocol error
	s = x.session()
	x.dc.deaf = true
	init, _ := appInit(x.key, 2)
	x.up(s, 1, appendFrame(appendFrame(nil, fOpen, 1, nil), fData, 1, init))
	code := 0
	for i := range 20 {
		if code = x.up(s, i+2, appendFrame(nil, fData, 1, make([]byte, maxPayload))); code != 204 {
			break
		}
	}
	if code != 404 {
		t.Error(code)
	}
}

func FuzzFrames(f *testing.F) {
	f.Add(appendFrame(appendFrame(nil, fOpen, 1, nil), fData, 1, []byte("x")))
	f.Add([]byte{fHello, 0, 0, 0, 0, 0, 0, 1, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := parseFrames(b)
		if err != nil {
			return
		}
		var out []byte
		for _, x := range fr {
			out = appendFrame(out, x.typ, x.stream, x.payload)
		}
		if !bytes.Equal(out, b) {
			t.Fatal("not the same")
		}
	})
}

func FuzzSocks(f *testing.F) {
	f.Add([]byte{5, 1, 0, 5, 1, 0, 1, 149, 154, 167, 51, 1, 187})
	f.Add([]byte{5, 1, 2, 1, 1, 'a', 1, 'b', 5, 1, 0, 3, 1, 'x', 0, 80})
	f.Fuzz(func(t *testing.T, b []byte) {
		dst, _, err := readRequest(bufio.NewReaderSize(bytes.NewReader(b), 512), io.Discard)
		if err == nil && !dst.IsValid() {
			t.Fatal("no address")
		}
	})
}
