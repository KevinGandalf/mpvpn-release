package check

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	fwLocal  = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	fwPolicy = `SOFTWARE\Policies\Microsoft\WindowsFirewall`
	ruleName = "MPVPN Lite"
)

// ReadFirewall reads profiles and rules. The registry has the same names in
// every language, unlike the output of netsh.
func ReadFirewall() (ps []Profile, rs []Rule) {
	for _, p := range []struct{ key, policy, name string }{
		{"PublicProfile", "PublicProfile", "öffentliche Netze"},
		{"StandardProfile", "PrivateProfile", "private Netze"},
		{"DomainProfile", "DomainProfile", "Firmennetze"},
	} {
		on, ok := dword(fwLocal+`\`+p.key, "EnableFirewall")
		if !ok {
			continue
		}
		out, _ := dword(fwLocal+`\`+p.key, "DefaultOutboundAction")
		// company policies win
		if v, ok := dword(fwPolicy+`\`+p.policy, "EnableFirewall"); ok {
			on = v
		}
		if v, ok := dword(fwPolicy+`\`+p.policy, "DefaultOutboundAction"); ok {
			out = v
		}
		ps = append(ps, Profile{Name: p.name, On: on != 0, BlockOutbound: out == 1})
	}
	for _, path := range []string{fwLocal + `\FirewallRules`, fwPolicy + `\FirewallRules`} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _ := k.ReadValueNames(0)
		for _, n := range names {
			v, _, err := k.GetStringValue(n)
			if err != nil {
				continue
			}
			if r, ok := ParseRule(v); ok && r.HasApp {
				if x, err := registry.ExpandString(r.App); err == nil {
					r.App = x
				}
				rs = append(rs, r)
			}
		}
		k.Close()
	}
	return ps, rs
}

func dword(path, name string) (uint64, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	return v, err == nil
}

func hidden(ctx context.Context, name string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return c
}

// system returns the full path of a Windows program (never one that lies
// beside us or in PATH: this program runs as administrator).
func system(name string) string {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		d = `C:\Windows\System32`
	}
	return d + `\` + name
}

// AllowFirewall creates the rules: the program may send, and the tunnels'
// UDP ports may receive. The web interface needs none.
func AllowFirewall(exe string) error {
	RemoveFirewall()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, a := range [][]string{
		{"dir=out", "protocol=any"},
		{"dir=in", "protocol=udp"},
	} {
		args := append([]string{"advfirewall", "firewall", "add", "rule", "name=" + ruleName, "action=allow", "enable=yes", "profile=any", "program=" + exe}, a...)
		if out, err := hidden(ctx, system("netsh.exe"), args...).CombinedOutput(); err != nil {
			return fmt.Errorf("netsh: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// RemoveFirewall deletes our rules (no error when there are none).
func RemoveFirewall() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = hidden(ctx, system("netsh.exe"), "advfirewall", "firewall", "delete", "rule", "name="+ruleName).Run()
}

// DNSBypass lets another program (nslookup) ask server directly. True means
// the answer came: a program can look up names past the tunnels.
func DNSBypass(server string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, _ := hidden(ctx, system("nslookup.exe"), "-timeout=2", "-retry=1", "-type=A", "dns.quad9.net.", server).CombinedOutput()
	return strings.Contains(string(out), "149.112.112.112")
}

// Bypass lets another program (curl, part of Windows) connect to server from
// the address of the physical network card, past the tunnels. known is false
// when the test could not run.
func Bypass(local netip.Addr, server string) (got, known bool) {
	exe := system("curl.exe")
	if _, err := os.Stat(exe); err != nil || !local.Is4() {
		return false, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	err := hidden(ctx, exe, "-q", "--noproxy", "*", "--interface", local.String(), "--connect-timeout", "4", "--max-time", "6",
		"-s", "-o", "NUL", "http://"+server+"/").Run()
	if err == nil {
		return true, true
	}
	var e *exec.ExitError
	// 7: no connection, 28: no answer in time
	return false, errors.As(err, &e) && (e.ExitCode() == 7 || e.ExitCode() == 28)
}
