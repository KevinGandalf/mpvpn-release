package app

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-win/internal/wfp"

	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const conf = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.8.0.2/32
DNS = 10.9.0.1
MTU = 1380
[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
Endpoint = 127.0.0.1:9
AllowedIPs = 0.0.0.0/0
`

type fakeLock struct{ on, lan bool }

func (l *fakeLock) Locked() (bool, error) { return l.on, nil }
func (l *fakeLock) Engage(lan bool) error { l.on, l.lan = true, lan; return nil }
func (l *fakeLock) Release() error        { l.on = false; return nil }

type fakeNet struct {
	lock       *fakeLock
	mode       wfp.Mode
	protectErr error
	log        []string
	captureErr error
	mtu        int
}

func (f *fakeNet) add(s string) { f.log = append(f.log, s) }
func (f *fakeNet) Open(mtu int) (stack.LinkEndpoint, error) {
	f.add("open")
	f.mtu = mtu
	return channel.New(16, uint32(mtu), ""), nil
}
func (f *fakeNet) Capture(_ int, m wfp.Mode) error {
	f.add("capture")
	if err := f.Protect(m); err != nil {
		return err
	}
	return f.captureErr
}
func (f *fakeNet) Protect(m wfp.Mode) error {
	if f.protectErr != nil {
		return f.protectErr
	}
	f.mode, f.lock.on = m, m.Kill
	return nil
}
func (f *fakeNet) Protection() (wfp.Mode, error)    { return f.mode, nil }
func (f *fakeNet) Info() (string, netip.Addr, bool) { return "Ethernet", netip.Addr{}, true }
func (f *fakeNet) StopCapture(keep bool) {
	f.add("stop")
	if !keep {
		f.lock.on = false
	}
}
func (f *fakeNet) Close() { f.add("close") }

func newApp(t *testing.T, f *fakeNet) (*App, string) {
	dir := t.TempDir()
	f.lock = &fakeLock{}
	a, err := New(dir, func(on func(string)) (Net, error) { on("fritz.box"); return f, nil }, f.lock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Shutdown)
	return a, dir
}

func TestConnectAndDisconnect(t *testing.T) {
	probeTarget = "127.0.0.1:1"
	f := &fakeNet{}
	a, dir := newApp(t, f)
	if err := a.Connect(); err == nil {
		t.Fatal("connected without a tunnel")
	}
	if err := a.Add("eins", conf); err != nil {
		t.Fatal(err)
	}
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	if f.mtu != 1380 {
		t.Errorf("mtu %d", f.mtu)
	}
	if err := a.Add("zwei", conf); err != nil {
		t.Fatal(err)
	}
	if err := a.First("zwei"); err != nil {
		t.Fatal(err)
	}
	s := a.Status()
	if !s.Connected || len(s.Tunnels) != 2 || s.Tunnels[0].Name != "zwei" || a.running().ups.Snapshot()[0].Name() != "zwei" {
		t.Fatalf("%+v", s)
	}
	if err := a.Enable("zwei", false); err != nil || a.running().ups.Len() != 1 {
		t.Fatal(err, a.running().ups.Len())
	}
	if err := a.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.log, " "); got != "open capture stop close" {
		t.Errorf("order: %s", got)
	}
	// a restart finds everything again
	b, err := New(dir, nil, &fakeLock{})
	if err != nil {
		t.Fatal(err)
	}
	if c := b.config(); len(c.Tunnels) != 2 || c.Connected || c.Tunnels[0].Enabled || !c.Tunnels[1].Enabled {
		t.Fatalf("%+v", c)
	}
}

func TestFailedConnectCleansUp(t *testing.T) {
	probeTarget = "127.0.0.1:1"
	f := &fakeNet{captureErr: errors.New("nein")}
	a, _ := newApp(t, f)
	a.Add("eins", conf)
	if err := a.Connect(); err == nil {
		t.Fatal("no error")
	}
	if got := strings.Join(f.log, " "); got != "open capture stop close" {
		t.Errorf("order: %s", got)
	}
	if s := a.Status(); s.Connected || s.Error != "nein" {
		t.Errorf("%+v", s)
	}
}

func TestAddRefusesBadFiles(t *testing.T) {
	a, _ := newApp(t, &fakeNet{})
	for name, c := range map[string]string{
		"leer": "", "text": "hallo", "ohne Schlüssel": strings.Replace(conf, "PrivateKey", "#", 1), "": conf,
	} {
		if err := a.Add(name, c); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
	if err := a.Add("eins", conf); err != nil {
		t.Fatal(err)
	}
	if err := a.Add("EINS", conf); err == nil {
		t.Error("same name twice")
	}
}

func TestBrokenConfigIsKept(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	os.WriteFile(p, []byte("{kaputt"), 0o600)
	if _, err := New(dir, nil, &fakeLock{}); err == nil {
		t.Fatal("no error")
	}
	if b, _ := os.ReadFile(p); string(b) != "{kaputt" {
		t.Fatal("overwritten")
	}
}

func TestKillSwitch(t *testing.T) {
	probeTarget = "127.0.0.1:1"
	f := &fakeNet{}
	a, _ := newApp(t, f)
	a.Add("eins", conf)

	// on from the start, and only while connected
	if s := a.Status(); !s.KillSwitch || !s.LAN || s.Locked {
		t.Fatalf("%+v", s)
	}
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	if s := a.Status(); !s.KillOn || !s.GuardOn || !f.mode.LAN {
		t.Fatalf("%+v", s)
	}
	if err := a.SetLAN(false); err != nil || f.mode.LAN {
		t.Fatal(err, f.mode)
	}
	// Windows refuses: the page must not claim otherwise
	f.protectErr = errors.New("nein")
	if err := a.SetKillSwitch(false); err == nil || !a.Status().KillSwitch {
		t.Fatal("setting changed although Windows refused")
	}
	f.protectErr = nil
	if err := a.Disconnect(); err != nil || f.lock.on {
		t.Fatal("still locked after disconnect", err)
	}

	// a failed first attempt leaves the PC as it was
	f.captureErr = errors.New("nein")
	if a.Connect() == nil || f.lock.on {
		t.Fatal("locked by a failed attempt")
	}
	// after a crash a failed attempt keeps the lock …
	f.lock.on = true
	if a.Connect() == nil || !a.Status().Locked {
		t.Fatal("a failed attempt opened the PC up")
	}
	// … until the user gives up
	if err := a.Disconnect(); err != nil || a.Status().Locked {
		t.Fatal("cannot release", err)
	}
	f.lock.on = true
	if err := a.SetKillSwitch(false); err != nil || f.lock.on {
		t.Fatal("switching off does not release", err)
	}
	// a kill switch that Windows refuses must not be skipped silently
	f.captureErr = nil
	a.SetKillSwitch(true)
	f.protectErr = errors.New("nein")
	if a.Connect() == nil || a.Status().Connected {
		t.Fatal("connected without the kill switch")
	}
}

func TestLockByHand(t *testing.T) {
	probeTarget = "127.0.0.1:1"
	f := &fakeNet{}
	a, dir := newApp(t, f)
	a.Add("eins", conf)
	a.SetKillSwitch(false) // the button works all the same
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := a.Lock(); err != nil {
		t.Fatal(err)
	}
	if s := a.Status(); s.Connected || !s.Locked || !s.ByHand {
		t.Fatalf("%+v", s)
	}
	// settings do not open it, but reach it
	if err := a.SetKillSwitch(false); err != nil || !f.lock.on {
		t.Fatal("released by a setting", err)
	}
	if err := a.SetLAN(false); err != nil || !f.lock.on || f.lock.lan {
		t.Fatal("own network still open", err)
	}
	// Windows starts again: its rules are gone, ours come back
	f.lock.on = false
	b, err := New(dir, nil, f.lock)
	if err != nil {
		t.Fatal(err)
	}
	if b.Resume(); !b.Status().Locked {
		t.Fatal("open after a restart")
	}
	// a failed attempt to connect does not open it
	f.captureErr = errors.New("nein")
	if a.Connect() == nil || !f.lock.on {
		t.Fatal("opened by a failed attempt")
	}
	f.captureErr = nil
	if err := a.Disconnect(); err != nil || a.Status().Locked || a.Status().ByHand {
		t.Fatal("cannot release", err)
	}
}

func TestResumeLocksFirst(t *testing.T) {
	probeTarget = "127.0.0.1:1"
	f := &fakeNet{}
	a, _ := newApp(t, f)
	a.Add("eins", conf)
	a.change(func(c *Config) error { c.Connected = true; return nil })
	start := a.startNet
	a.startNet = func(on func(string)) (Net, error) {
		if !f.lock.on {
			t.Error("not locked while connecting")
		}
		return start(on)
	}
	if a.Resume(); !a.Status().Connected {
		t.Fatal("not connected")
	}
}
