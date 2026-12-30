package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/openvpn"
	"github.com/KevinGandalf/mpvpn-win/internal/core/uplink"
)

// pki makes a CA, a server and a client certificate.
func pki(t *testing.T, dir string) {
	t.Helper()
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("no openssl")
	}
	run := func(args ...string) {
		c := exec.Command("openssl", args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
	}
	key := []string{"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"}
	run(append([]string{"req", "-x509", "-days", "30", "-subj", "/CN=ca", "-keyout", "ca.key", "-out", "ca.crt"}, key...)...)
	for name, use := range map[string]string{"server": "serverAuth", "client": "clientAuth"} {
		run(append([]string{"req", "-x509", "-days", "30", "-subj", "/CN=" + name, "-CA", "ca.crt", "-CAkey", "ca.key",
			"-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=" + use, "-keyout", name + ".key", "-out", name + ".crt"}, key...)...)
	}
}

func files(t *testing.T, dir string, names ...string) (l []openvpn.File) {
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		l = append(l, openvpn.File{Name: n, Data: b})
	}
	return l
}

const ovpn = "client\r\ndev tun\r\nproto udp\r\nremote 127.0.0.1 11940\r\nauth-user-pass login.txt\r\nremote-cert-tls server\r\nca ca.crt\r\ncert client.crt\r\nkey client.key\r\n"

func TestAddOpenVPN(t *testing.T) {
	dir := t.TempDir()
	pki(t, dir)
	a, _ := newApp(t, &fakeNet{})
	x := Extra{User: "nutzer", Password: "geh$1eim"}
	fails := func(x Extra, want string) {
		t.Helper()
		if err := a.AddWith("ovpn", ovpn, x); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
	fails(x, "ca.crt, client.crt, client.key")
	x.Files = files(t, dir, "ca.crt", "server.crt", "client.key")
	fails(x, "Zertifikate")
	x.Files = files(t, dir, "ca.crt", "client.crt", "client.key")
	fails(Extra{Files: x.Files}, "Benutzername und Passwort")
	fails(Extra{Files: x.Files, User: "a\n<ca>", Password: "b"}, "in einer Zeile")
	if err := a.AddWith("ovpn", ovpn, x); err != nil {
		t.Fatal(err)
	}
	c, err := openvpn.Parse(a.config().Tunnels[0].Conf)
	if err != nil || c.Username != "nutzer" || c.Password != "geh$1eim" || len(c.Cert) == 0 {
		t.Errorf("stored profile: %v", err)
	}
	if e := a.Status().Tunnels[0].Endpoint; e != "OpenVPN udp://127.0.0.1:11940" {
		t.Error(e)
	}
	if err := a.Add("x", "hallo"); err == nil || !strings.Contains(err.Error(), "OpenVPN-Profil") {
		t.Error(err)
	}
}

// TestOpenVPNServer runs against the real thing (root, openvpn, /dev/net/tun).
func TestOpenVPNServer(t *testing.T) {
	bin, err := exec.LookPath("openvpn")
	if err != nil || os.Getuid() != 0 {
		t.Skip("needs openvpn and root")
	}
	port := strconv.Itoa(20000 + os.Getpid()%20000) // several runs at a time
	subnet := fmt.Sprintf("10.99.%d.", os.Getpid()%256)
	for _, proto := range []string{"udp", "tcp"} {
		t.Run(proto, func(t *testing.T) {
			dir := t.TempDir()
			pki(t, dir)
			os.WriteFile(filepath.Join(dir, "auth.sh"), []byte("#!/bin/sh\n[ \"$username:$password\" = 'nutzer:geh$1eim' ]\n"), 0o755)
			s := exec.Command(bin, "--dev", "tun", "--proto", map[string]string{"udp": "udp", "tcp": "tcp-server"}[proto], "--local", "127.0.0.1", "--port", port,
				"--server", subnet+"0", "255.255.255.0", "--topology", "subnet", "--ca", "ca.crt", "--cert", "server.crt", "--key", "server.key", "--dh", "none",
				"--keepalive", "5", "20", "--script-security", "3", "--auth-user-pass-verify", filepath.Join(dir, "auth.sh"), "via-env", "--push", "dhcp-option DNS "+subnet+"1")
			s.Dir = dir
			log := &strings.Builder{}
			s.Stdout, s.Stderr = log, log
			if err := s.Start(); err != nil {
				t.Fatal(err)
			}
			stopped := false
			stop := func() {
				if !stopped {
					stopped = true
					s.Process.Signal(os.Interrupt)
					s.Wait()
				}
			}
			defer stop()
			var l net.Listener
			for end := time.Now().Add(10 * time.Second); l == nil; time.Sleep(100 * time.Millisecond) {
				if l, err = net.Listen("tcp", subnet+"1:0"); err != nil && time.Now().After(end) {
					stop()
					t.Skipf("the server does not come up here: %s", log)
				}
			}
			defer l.Close()
			go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "von "+r.RemoteAddr) }))
			old := probeTarget
			probeTarget = l.Addr().String()
			defer func() { probeTarget = old }()

			a, _ := newApp(t, &fakeNet{})
			conf := strings.NewReplacer("proto udp", "proto "+proto, "11940", port).Replace(ovpn)
			x := Extra{User: "nutzer", Password: "falsch", Files: files(t, dir, "ca.crt", "client.crt", "client.key")}
			if err := a.AddWith("falsch", conf, x); err != nil {
				t.Fatal(err)
			}
			x.Password = "geh$1eim"
			if err := a.AddWith("ovpn", conf, x); err != nil {
				t.Fatal(err)
			}
			if err := a.Connect(); err != nil {
				t.Fatal(err)
			}
			wait := func(what string, f func(bad, good TunnelStatus) bool) {
				t.Helper()
				// over UDP the server now and then drops the client without a word;
				// the reason then comes with the next try, after 30 seconds
				for end := time.Now().Add(45 * time.Second); ; time.Sleep(50 * time.Millisecond) {
					s := a.Status().Tunnels
					if f(s[0], s[1]) {
						return
					}
					if time.Now().After(end) {
						t.Fatalf("%s: %+v", what, s)
					}
				}
			}
			wait("connect", func(bad, good TunnelStatus) bool {
				return good.State == "up" && strings.Contains(bad.Problem, "lehnt die Anmeldung ab")
			})
			get := func() {
				t.Helper()
				c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: a.Dial}}
				r, err := c.Get("http://" + probeTarget)
				if err != nil {
					t.Fatal(err)
				}
				b, _ := io.ReadAll(r.Body)
				if r.Body.Close(); !strings.HasPrefix(string(b), "von "+subnet) {
					t.Errorf("answer %q", b)
				}
			}
			get()
			// another network card: the session must move, not wait for a timeout
			u := a.running().ups.Get("ovpn").(*uplink.OVPNUplink)
			uplink.SetPhysical(1)
			defer uplink.ClearPhysical()
			wait("move", func(_, good TunnelStatus) bool { return u.Heals() == 1 && good.State == "up" })
			get()
			if u.DNSServer() != subnet+"1:53" {
				t.Error("DNS server", u.DNSServer())
			}
			if _, err := u.Ping(context.Background(), netip.MustParseAddr(subnet+"1"), []byte{8, 0, 0xf7, 0xfd, 0, 1, 0, 1}); err != nil {
				t.Error("ping:", err)
			}
		})
	}
}
