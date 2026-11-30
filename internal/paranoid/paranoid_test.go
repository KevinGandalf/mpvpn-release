package paranoid

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/tlsutil"
)

func testKey(t *testing.T) []byte {
	k, err := ParseKey(NewKey())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestTokenVerify(t *testing.T) {
	key := testKey(t)
	v := newVerifier(key)
	tok := Token(key, time.Now())
	if len(tok) != 52 || strings.ToLower(tok) != tok {
		t.Fatalf("token %q", tok)
	}
	if !v.check(tok) {
		t.Fatal("valid token refused")
	}
	if v.check(tok) {
		t.Fatal("replayed token accepted")
	}
	if v.check(Token(testKey(t), time.Now())) {
		t.Fatal("token with another key accepted")
	}
	if v.check(Token(key, time.Now().Add(-10*time.Minute))) || v.check(Token(key, time.Now().Add(10*time.Minute))) {
		t.Fatal("token outside the time window accepted")
	}
	bad := []byte(Token(key, time.Now()))
	bad[40] ^= 1
	if v.check(string(bad)) || v.check("") || v.check("not-a-token") {
		t.Fatal("garbage accepted")
	}
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func freeUDPPort(t *testing.T) int {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

func testCert(t *testing.T) *tls.Certificate {
	c, _, _, err := tlsutil.GenerateSelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	return &c
}

// Every protocol: a valid knock counts, a wrong one does not, and the answer
// on the wire is the same failed login / NXDOMAIN either way.
func TestKnockAllProtocols(t *testing.T) {
	key := testKey(t)
	var beats atomic.Int32
	var last atomic.Value
	g := New(t.TempDir(), testCert(t), func() { t.Error("fired") })
	g.tick = time.Hour
	ports := map[string]int{"imap": freePort(t), "imaps": freePort(t), "smtp": freePort(t), "submission": freePort(t), "dns": freeUDPPort(t)}
	g.Configure(Config{Enabled: true, Interval: time.Hour, Protocols: ProtocolOrder, Bind: "127.0.0.1", Ports: ports, Key: key})
	if st := g.Status(); len(st.Listening) != 5 || len(st.Errors) != 0 {
		t.Fatalf("listeners: %+v", st)
	}
	before := g.Status().LastBeat
	for _, p := range ProtocolOrder {
		target := p + "://127.0.0.1:" + strconv.Itoa(ports[p])
		if err := Knock(target, key); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		st := g.Status()
		if st.LastBeat.Before(before) {
			t.Fatalf("%s: last beat went back", p)
		}
		if !strings.HasPrefix(st.LastFrom, p+" ") {
			t.Fatalf("%s: knock not counted (last from %q)", p, st.LastFrom)
		}
		beats.Add(1)
		last.Store(st.LastFrom)
		// wrong key: nothing changes
		g.mu.Lock()
		g.lastFrom = "reset"
		g.mu.Unlock()
		if err := Knock(target, testKey(t)); err != nil {
			t.Fatalf("%s wrong key: %v", p, err)
		}
		if g.Status().LastFrom != "reset" {
			t.Fatalf("%s: knock with a wrong key counted", p)
		}
	}
	if beats.Load() != 5 {
		t.Fatal("not all protocols knocked")
	}
	g.Configure(Config{})
}

// What an observer sees: a normal greeting and a failed login.
func TestIMAPLooksNormal(t *testing.T) {
	key := testKey(t)
	port := freePort(t)
	g := New(t.TempDir(), nil, func() {})
	g.Configure(Config{Enabled: true, Interval: time.Hour, Protocols: []string{"imap"}, Bind: "127.0.0.1", Ports: map[string]int{"imap": port}, Key: key})
	defer g.Configure(Config{})
	for _, pass := range []string{"wrong", Token(key, time.Now())} {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(c)
		greet, _ := r.ReadString('\n')
		if !strings.HasPrefix(greet, "* OK") || !strings.Contains(greet, "Dovecot") {
			t.Fatalf("greeting %q", greet)
		}
		c.Write([]byte("x LOGIN me " + pass + "\r\n"))
		resp, _ := r.ReadString('\n')
		if resp != "x NO [AUTHENTICATIONFAILED] Authentication failed.\r\n" {
			t.Fatalf("login answer %q", resp)
		}
		c.Close()
	}
	// SASL PLAIN via AUTHENTICATE also counts
	g.mu.Lock()
	g.lastFrom = "reset"
	g.mu.Unlock()
	c, _ := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	r := bufio.NewReader(c)
	r.ReadString('\n')
	c.Write([]byte("y AUTHENTICATE PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00u\x00"+Token(key, time.Now()))) + "\r\n"))
	r.ReadString('\n')
	c.Close()
	if g.Status().LastFrom == "reset" {
		t.Fatal("AUTHENTICATE PLAIN knock not counted")
	}
}

func TestDeadlineFiresOnceAndResume(t *testing.T) {
	dir := t.TempDir()
	key := testKey(t)
	var fired atomic.Int32
	g := New(dir, nil, func() { fired.Add(1) })
	g.tick = 10 * time.Millisecond
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	nowFn := func() time.Time { return time.Unix(0, clock.Load()) }
	g.now = nowFn
	now := nowFn()
	set := func(t time.Time) { now = t; clock.Store(t.UnixNano()) }
	g.Configure(Config{Enabled: true, Interval: time.Hour, Protocols: nil, Key: key})
	st := g.Status()
	if !st.Deadline.Equal(now.Add(time.Hour).Truncate(0)) && st.Deadline.Sub(now) != time.Hour {
		t.Fatalf("deadline %v", st.Deadline)
	}
	if _, err := os.Stat(filepath.Join(dir, "paranoid.lastbeat")); err != nil {
		t.Fatal("no stamp written")
	}
	// a knock moves the deadline
	set(now.Add(50 * time.Minute))
	g.beat("test")
	if d := g.Status().Deadline.Sub(now); d != time.Hour {
		t.Fatalf("after knock deadline in %v", d)
	}
	// overdue: fires exactly once
	set(now.Add(61 * time.Minute))
	g.signal()
	time.Sleep(100 * time.Millisecond)
	if fired.Load() != 1 {
		t.Fatalf("fired %d times", fired.Load())
	}
	time.Sleep(50 * time.Millisecond)
	if fired.Load() != 1 || !g.Status().Fired {
		t.Fatal("fired more than once")
	}

	// restart inside an overdue period: only the start grace is added
	var fired2 atomic.Int32
	g2 := New(dir, nil, func() { fired2.Add(1) })
	g2.tick = 10 * time.Millisecond
	g2.now = nowFn
	g2.started = now
	g2.Configure(Config{Enabled: true, Interval: time.Hour, StartGrace: 10 * time.Minute, Key: key})
	if st := g2.Status(); st.LastFrom != "before restart" || st.Deadline.Sub(now) != 10*time.Minute {
		t.Fatalf("resume: %+v (deadline in %v)", st, st.Deadline.Sub(now))
	}
	set(now.Add(11 * time.Minute))
	g2.signal()
	time.Sleep(100 * time.Millisecond)
	if fired2.Load() != 1 {
		t.Fatal("restart bought more than the start grace")
	}

	// switched off: the stamp goes, switching on again starts fresh
	g2.Configure(Config{})
	if _, err := os.Stat(filepath.Join(dir, "paranoid.lastbeat")); err == nil {
		t.Fatal("stamp left after switching off")
	}
	var fired3 atomic.Int32
	g3 := New(dir, nil, func() { fired3.Add(1) })
	g3.tick = 10 * time.Millisecond
	g3.now = nowFn
	g3.Configure(Config{Enabled: true, Interval: time.Hour, Key: key})
	if st := g3.Status(); st.LastFrom != "switched on" || st.Deadline.Sub(now) != time.Hour {
		t.Fatalf("fresh start: %+v", st)
	}
	time.Sleep(50 * time.Millisecond)
	if fired3.Load() != 0 {
		t.Fatal("fresh start fired")
	}
}

func TestEnabledWithoutKeyIsOff(t *testing.T) {
	g := New(t.TempDir(), nil, func() { t.Error("fired") })
	g.Configure(Config{Enabled: true, Interval: time.Minute})
	st := g.Status()
	if st.Enabled || len(st.Errors) == 0 {
		t.Fatalf("without key: %+v", st)
	}
}

func TestFormatDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{72 * time.Hour: "3d", 90 * time.Minute: "1h30m", 15 * time.Minute: "15m", 6 * time.Hour: "6h"} {
		if got := FormatDuration(d); got != want {
			t.Errorf("%v: %q want %q", d, got, want)
		}
	}
}
