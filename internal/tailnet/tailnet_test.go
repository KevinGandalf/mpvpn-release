package tailnet

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseUplink(t *testing.T) {
	c, err := ParseUplink("[Tailscale]\nLoginServer = https://hs.example.org/\nAuth_Key = hskey-auth-abc_123\nExitNode = exit-fra\nEphemeral = yes\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.LoginServer != "https://hs.example.org" || c.AuthKey != "hskey-auth-abc_123" || c.ExitNode != "exit-fra" || !c.Ephemeral || c.UDP != "auto" {
		t.Fatalf("parsed %+v", c)
	}
	for _, bad := range []string{
		"[Tailscale]\nLoginServer = https://hs.example.org\n", // no exit node: would leave the host past the tunnels
		"[Tailscale]\nExitNode = x\nLoginServer = ftp://hs\n",
		"[Tailscale]\nExitNode = x\nAuthKey = a b c d e f g h\n",
		"[Tailscale]\nExitNode = x\nHostname = Not_Valid\n",
		"[Tailscale]\nExitNode = x\nUDP = via\n",
		"[Tailscale]\nExitNode = x\nFoo = 1\n",
		"[Peer]\nExitNode = x\n",
		"ExitNode = x\n",
	} {
		if _, err := ParseUplink(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if !IsUplink("# x\n [tailscale] \nExitNode=a") || IsUplink("[SOCKS5]\nServer=a:1") {
		t.Fatal("IsUplink")
	}
}

func TestDefaultHostname(t *testing.T) {
	if h := DefaultHostname("TS_Fra 1"); h != "mpvpn-ts-fra-1" {
		t.Fatal(h)
	}
	if h := DefaultHostname(strings.Repeat("a", 100)); len(h) > 63 || ValidHostname(h) != nil {
		t.Fatal(h)
	}
}

func TestUpArgs(t *testing.T) {
	a := strings.Join(UpOptions{LoginServer: "https://hs", Hostname: "mpvpn", ExitNode: "exit-fra", ShieldsUp: true}.Args("/run/k"), " ")
	if e := strings.Join(UpOptions{ExitNode: "exit-fra"}.ExitArgs(), " "); e != "set --exit-node=exit-fra --exit-node-allow-lan-access=false" {
		t.Error(e)
	}
	for _, want := range []string{"up --reset", "--accept-dns=false", "--accept-routes=false", "--login-server=https://hs", "--auth-key=file:/run/k", "--shields-up"} {
		if !strings.Contains(a, want) {
			t.Errorf("missing %q in %s", want, a)
		}
	}
	b := strings.Join(UpOptions{AuthKey: "secret", AdvertiseExitNode: true, AdvertiseRoutes: []string{"192.168.1.0/24", "10.0.0.0/24"}, NetfilterOff: true}.Args(""), " ")
	if strings.Contains(b, "secret") || strings.Contains(b, "--auth-key") || !strings.Contains(b, "--advertise-exit-node") ||
		!strings.Contains(b, "--advertise-routes=192.168.1.0/24,10.0.0.0/24") || !strings.Contains(b, "--netfilter-mode=off") || strings.Contains(b, "--exit-node=") {
		t.Fatal(b)
	}
}

const statusJSONSample = `{
  "BackendState": "Running",
  "TailscaleIPs": ["100.64.0.7", "fd7a:115c:a1e0::7"],
  "Self": {"HostName": "mpvpn-ts-fra"},
  "Health": ["some warning"],
  "ExitNodeStatus": {"ID": "n1", "Online": true, "TailscaleIPs": ["100.64.0.2/32"]},
  "Peer": {
    "a": {"HostName": "exit-fra", "Online": true, "ExitNode": true},
    "b": {"HostName": "phone", "Online": false}
  }
}`

func TestParseStatus(t *testing.T) {
	st, err := ParseStatus([]byte(statusJSONSample))
	if err != nil {
		t.Fatal(err)
	}
	st.Running = true
	if st.BackendState != "Running" || len(st.IPs) != 1 || st.IPs[0] != "100.64.0.7" || st.ExitNode != "exit-fra" || !st.ExitOnline || st.Peers != 2 || st.PeersOnline != 1 || st.Hostname != "mpvpn-ts-fra" {
		t.Fatalf("%+v", st)
	}
	if !st.Ready(true) {
		t.Fatal("not ready")
	}
	st.ExitOnline = false
	if st.Ready(true) || !st.Ready(false) {
		t.Fatal("ready with offline exit node")
	}
	login, _ := ParseStatus([]byte(`{"BackendState":"NeedsLogin","AuthURL":"https://hs/register/abc"}`))
	if login.AuthURL == "" || login.Ready(false) {
		t.Fatalf("%+v", login)
	}
}

// fake tailscaled/tailscale: record arguments, create the socket file,
// answer status with the sample above.
func fakeBinaries(t *testing.T) string {
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	TailscaledPath = write("tailscaled", `echo "tailscaled $*" >> `+log+`
for a in "$@"; do case "$a" in --socket=*) s="${a#--socket=}";; esac; done
: > "$s"
trap 'exit 0' TERM
while :; do sleep 0.05; done
`)
	if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(statusJSONSample), 0o644); err != nil {
		t.Fatal(err)
	}
	TailscalePath = write("tailscale", `echo "tailscale $*" >> `+log+`
for a in "$@"; do case "$a" in --auth-key=file:*) echo "key=$(cat "${a#--auth-key=file:}")" >> `+log+`;; esac; done
case "$*" in *" status --json"*) cat `+filepath.Join(dir, "status.json")+`;; esac
exit 0
`)
	return log
}

func TestDaemonLifecycle(t *testing.T) {
	log := fakeBinaries(t)
	RunDir = t.TempDir()
	defer func() { TailscaledPath, TailscalePath, RunDir = "tailscaled", "tailscale", "/run/mpvpn-tailscale" }()
	d, err := Start(Options{Name: "uplink-x", Tun: "userspace-networking", SOCKS: "127.0.0.1:41081"},
		UpOptions{LoginServer: "https://hs", AuthKey: "hskey-abc", ExitNode: "exit-fra", ShieldsUp: true})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !d.Status().Ready(true) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		d.refresh()
	}
	if !d.Status().Ready(true) {
		t.Fatalf("not ready: %+v", d.Status())
	}
	time.Sleep(200 * time.Millisecond)
	_ = d.Close()
	b, _ := os.ReadFile(log)
	calls := string(b)
	for _, want := range []string{"--no-logs-no-support", "--tun=userspace-networking", "--socks5-server=127.0.0.1:41081", "--state=mem:", " up --reset", " set --exit-node=exit-fra", "key=hskey-abc"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in\n%s", want, calls)
		}
	}
	if strings.Contains(strings.ReplaceAll(calls, "key=hskey-abc", ""), "hskey-abc") {
		t.Errorf("auth key on a command line:\n%s", calls)
	}
	if _, err := os.Stat(filepath.Join(RunDir, "uplink-x", "authkey")); !os.IsNotExist(err) {
		t.Error("auth key file left behind")
	}
}

func TestStartMissing(t *testing.T) {
	TailscaledPath = "/nonexistent/tailscaled"
	defer func() { TailscaledPath = "tailscaled" }()
	if _, err := Start(Options{Name: "x"}, UpOptions{}); err != ErrMissing {
		t.Fatal(err)
	}
}

func TestEnsureUplinkUser(t *testing.T) {
	added := false
	oldL, oldA := lookupUser, addUser
	defer func() { lookupUser, addUser = oldL, oldA }()
	lookupUser = func(string) (*userT, error) {
		if !added {
			return nil, os.ErrNotExist
		}
		return &userT{Uid: "101", Gid: "102"}, nil
	}
	addUser = func(name string) error {
		if name != UplinkUser {
			t.Fatal(name)
		}
		added = true
		return nil
	}
	uid, gid, err := EnsureUplinkUser()
	if err != nil || uid != 101 || gid != 102 || !added {
		t.Fatal(uid, gid, err)
	}
}

func TestKillStale(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "tailscaled")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nwhile :; do sleep 0.05; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "tailscaled.sock")
	cmd := exec.Command(bin, "--socket="+sock)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	pidFile := filepath.Join(dir, "pid")
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
	killStale(filepath.Join(dir, "other-pid"), sock)     // missing file: nothing
	killStale(pidFile, filepath.Join(dir, "other.sock")) // other instance: left alone
	select {
	case <-done:
		t.Fatal("killed a tailscaled of another instance")
	case <-time.After(200 * time.Millisecond):
	}
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
	killStale(pidFile, sock)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stale tailscaled still running")
	}
}
