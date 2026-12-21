//go:build linux

package fremd

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// The test binary is also the wrapper (MaybeWrap) and the fake provider
// client ("fake-socks": a SOCKS5 server like AdGuard's in socks mode).
func TestMain(m *testing.M) {
	MaybeWrap()
	if len(os.Args) > 2 && os.Args[1] == "fake-socks" {
		fakeSOCKS(os.Args[2])
		return
	}
	// fake-agclient DIR: like AdGuard's connect: ends "not logged in"
	// until DIR/logged-in exists
	if len(os.Args) > 2 && os.Args[1] == "fake-agclient" {
		if _, err := os.Stat(filepath.Join(os.Args[2], "logged-in")); err != nil {
			os.Stdout.WriteString("You are not logged in\n")
			os.Exit(1)
		}
		fakeSOCKS("127.0.0.1:1080")
		return
	}
	// fake-login DIR: prints a link, waits for DIR/go, logs in
	if len(os.Args) > 2 && os.Args[1] == "fake-login" {
		os.Stdout.WriteString("You need to authorize in your browser. The following link will be available for 600 seconds: https://auth.example.net/device?code=XY12\n")
		for {
			if _, err := os.Stat(filepath.Join(os.Args[2], "go")); err == nil {
				_ = os.WriteFile(filepath.Join(os.Args[2], "logged-in"), nil, 0o600)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	os.Exit(m.Run())
}

// fakeSOCKS is a minimal SOCKS5 server (no auth, CONNECT to IPv4).
func fakeSOCKS(addr string) {
	l, err := net.Listen("tcp4", addr)
	if err != nil {
		os.Exit(3)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			b := make([]byte, 262)
			if _, err := io.ReadFull(c, b[:2]); err != nil {
				return
			}
			if _, err := io.ReadFull(c, b[:b[1]]); err != nil {
				return
			}
			c.Write([]byte{5, 0})
			if _, err := io.ReadFull(c, b[:10]); err != nil || b[1] != 1 || b[3] != 1 {
				return
			}
			dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), binary.BigEndian.Uint16(b[8:10]))
			up, err := net.DialTimeout("tcp4", dst.String(), 3*time.Second)
			if err != nil {
				c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
				return
			}
			defer up.Close()
			c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			go io.Copy(up, c)
			io.Copy(c, up)
		}(c)
	}
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (network namespaces)")
	}
	for _, b := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip("needs " + b)
		}
	}
}

// TestClientNamespace starts a fake client in its namespace and checks:
// the client's own connections reach the outside over the veth, MPVPN's
// marked connections do not (kill switch), but they reach the client's
// SOCKS5 server, and through it the outside; the client sees its own
// resolv.conf and /run; -client-run works.
func TestClientNamespace(t *testing.T) {
	needRoot(t)
	tmp := t.TempDir()
	// RunDir below /run, as in production: the client's /run hides it
	BinDir, DataDir, RunDir = filepath.Join(tmp, "bin"), filepath.Join(tmp, "data"), testRunDir(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse("[Client]\nPreset = custom\nStart = " + self + " fake-socks 127.0.0.1:1080\nMode = socks\n")
	if err != nil {
		t.Fatal(err)
	}
	var seen *Namespace
	inst, err := Start("t1", c, []netip.Addr{netip.MustParseAddr("192.0.2.53")}, func(ns *Namespace) { seen = ns })
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	ns := inst.Namespace()
	if seen != ns || ns.Host != "mpfc0" || ns.HostAddr.String() != "10.231.0.1" || ns.PeerAddr.String() != "10.231.0.2" {
		t.Fatalf("namespace: %+v", ns)
	}

	// "the internet": a TCP server on the host side of the veth
	l, err := net.Listen("tcp4", ns.HostAddr.String()+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("hello from the internet\n"))
			c.Close()
		}
	}()
	target := l.Addr().String()

	waitFor(t, "client running", func() bool { return inst.Ready() == nil })

	// 0. control: an unmarked socket in the namespace (like the client's) gets out
	if err := ns.Do(func() error {
		c, err := net.DialTimeout("tcp4", target, 2*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}); err != nil {
		t.Fatalf("unmarked connection from the namespace: %v", err)
	}

	// 1. MPVPN's marked socket straight out over the veth: dropped
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	if c, err := ns.Dial(ctx, "tcp", target, ""); err == nil {
		c.Close()
		t.Fatal("kill switch: a marked connection left over the veth")
	}
	cancel()

	// 2. through the client's SOCKS5 server (lo in the namespace): passes,
	// the client's own connection goes out over the veth
	var got []byte
	waitFor(t, "SOCKS5 through the client", func() bool {
		d, err := proxy.SOCKS5("tcp", "127.0.0.1:1080", nil, dialerFunc(func(ctx context.Context, nw, a string) (net.Conn, error) {
			return ns.Dial(ctx, nw, a, "")
		}))
		if err != nil {
			return false
		}
		c, err := d.(proxy.ContextDialer).DialContext(context.Background(), "tcp", target)
		if err != nil {
			return false
		}
		defer c.Close()
		got, _ = io.ReadAll(c)
		return len(got) > 0
	})
	if !bytes.Contains(got, []byte("hello from the internet")) {
		t.Fatalf("through the client: %q", got)
	}

	// 3. the client's view: own resolv.conf and /run (-client-run)
	var out bytes.Buffer
	if err := RunCLI("t1", []string{"/bin/sh", "-c", "cat /etc/resolv.conf; touch /run/mpvpn-test-marker; ls /run"}, nil, &out, &out); err != nil {
		t.Fatalf("RunCLI: %v: %s", err, out.String())
	}
	if !strings.Contains(out.String(), "nameserver 192.0.2.53") || !strings.Contains(out.String(), "mpvpn-test-marker") {
		t.Fatalf("client view: %s", out.String())
	}
	if _, err := os.Stat("/run/mpvpn-test-marker"); err == nil {
		os.Remove("/run/mpvpn-test-marker")
		t.Fatal("/run of the client is the host's")
	}
	if _, err := os.Stat(filepath.Join(RunDir, "t1", "run", "mpvpn-test-marker")); err != nil {
		t.Fatal("client /run not in its run dir")
	}

	// 4. the firewall comes back when a client flushes it
	cmd := exec.Command("nft", "flush", "ruleset")
	if err := ns.Run(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if ns.FirewallLoaded() {
		t.Fatal("flush did not remove the table")
	}
	waitFor(t, "firewall reloaded", ns.FirewallLoaded)

	// 5. Close removes the namespace and the veth
	if err := inst.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/run/netns/" + ns.Name); err == nil {
		t.Fatal("namespace left behind")
	}
	if err := exec.Command("ip", "link", "show", ns.Host).Run(); err == nil {
		t.Fatal("veth left behind")
	}
}

// TestClientLogin: a client that is not logged in is reported so, the login
// from the admin UI shows the client's link and, once done, the client is
// started again right away and gets ready.
func TestClientLogin(t *testing.T) {
	needRoot(t)
	tmp := t.TempDir()
	BinDir, DataDir, RunDir = filepath.Join(tmp, "bin"), filepath.Join(tmp, "data"), filepath.Join(tmp, "run")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	flag := filepath.Join(tmp, "flags")
	if err := os.MkdirAll(flag, 0o700); err != nil {
		t.Fatal(err)
	}
	c, err := Parse("[Client]\nPreset = custom\nStart = " + self + " fake-agclient " + flag + "\nMode = socks\n")
	if err != nil {
		t.Fatal(err)
	}
	planHook = func(p *Plan) {
		p.Login = []string{self, "fake-login", flag}
		p.LoginNeeded = "not logged in"
	}
	defer func() { planHook = nil }()
	inst, err := Start("t2", c, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.Close()
	waitFor(t, "needs login", func() bool { return inst.Status().NeedsLogin })
	if st := inst.Status(); !st.CanLogin || !strings.Contains(st.Error, "not logged in") {
		t.Fatalf("status %+v", st)
	}
	ls, err := inst.StartLogin()
	if err != nil {
		t.Fatal(err)
	}
	if ls.State != "waiting" || ls.URL != "https://auth.example.net/device?code=XY12" {
		t.Fatalf("login %+v", ls)
	}
	if again, _ := inst.StartLogin(); again.URL != ls.URL {
		t.Fatal("a second login did not return the running one")
	}
	// the backoff has grown meanwhile; the login must start the client now
	time.Sleep(3 * time.Second)
	_ = os.WriteFile(filepath.Join(flag, "go"), nil, 0o600)
	start := time.Now()
	waitFor(t, "login done", func() bool { return inst.Login().State == "done" })
	waitFor(t, "client ready after login", func() bool { return inst.Ready() == nil })
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("client started %v after the login", d)
	}
	if st := inst.Status(); st.NeedsLogin || st.Error != "" {
		t.Fatalf("status after login %+v", st)
	}
}

func testRunDir(t *testing.T) string {
	d, err := os.MkdirTemp("/run", "mpvpn-fremd-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

type dialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialerFunc) Dial(network, addr string) (net.Conn, error) {
	return f(context.Background(), network, addr)
}
func (f dialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}
