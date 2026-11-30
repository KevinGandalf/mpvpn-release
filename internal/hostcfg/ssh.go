// Package hostcfg changes host services from the admin UI, live: the SSH
// server (port, password login, authorized keys).
//
// MPVPN only writes its own files: /etc/ssh/sshd_config.d/10-mpvpn.conf
// (sshd uses the first value it reads, so this drop-in wins over the
// distribution's 50-*.conf) and a marked block in the user's
// authorized_keys. Every change is checked with "sshd -t" before sshd is
// reloaded; if the check fails the previous files are put back, so a typo can
// never lock anybody out. Open SSH sessions survive the reload.
package hostcfg

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// SSH is the managed part of the SSH server configuration.
type SSH struct {
	Port         int      // 0: leave as configured
	PasswordAuth bool     // false: keys only
	User         string   // whose authorized_keys get Keys ("" = root)
	Keys         []string // public keys (authorized_keys lines)
}

// Paths and commands, replaced in tests.
type Host struct {
	DropIn string // sshd drop-in written by MPVPN
	Passwd string
	Sshd   string     // sshd binary for "sshd -t"
	Reload [][]string // tried in order until one succeeds
	HomeOf func(user string) (home string, uid, gid int, err error)
	mu     sync.Mutex
}

// Default is the real host.
var Default = &Host{
	DropIn: "/etc/ssh/sshd_config.d/10-mpvpn.conf",
	Sshd:   "sshd",
	Reload: [][]string{{"rc-service", "sshd", "reload"}, {"systemctl", "reload", "ssh"}, {"systemctl", "reload", "sshd"}},
	HomeOf: lookupHome,
}

func lookupHome(name string) (string, int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return "", 0, 0, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return u.HomeDir, uid, gid, nil
}

const (
	blockBegin = "# >>> managed by MPVPN (admin UI) – edits here are replaced"
	blockEnd   = "# <<< managed by MPVPN"
)

// CheckKeys parses public keys (one per line, authorized_keys format) and
// returns them normalised. Comments and empty lines are dropped.
func CheckKeys(lines []string) ([]string, error) {
	var out []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		pk, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(l))
		if err != nil {
			short := l
			if len(short) > 40 {
				short = short[:40] + "…"
			}
			return nil, fmt.Errorf("not an SSH public key (ssh-ed25519 / ssh-rsa …): %q", short)
		}
		if pk.Type() == ssh.KeyAlgoRSA {
			if ck, ok := pk.(ssh.CryptoPublicKey); ok {
				if r, ok := ck.CryptoPublicKey().(interface{ Size() int }); ok && r.Size()*8 < 2048 {
					return nil, errors.New("RSA keys need at least 2048 bits")
				}
			}
		}
		k := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
		if comment = strings.TrimSpace(comment); comment != "" {
			k += " " + strings.ReplaceAll(comment, "\n", " ")
		}
		out = append(out, k)
	}
	return out, nil
}

// Apply writes the configuration, checks it with sshd -t and reloads sshd.
func (h *Host) Apply(c SSH) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	keys, err := CheckKeys(c.Keys)
	if err != nil {
		return err
	}
	if c.Port != 0 && (c.Port < 1 || c.Port > 65535) {
		return errors.New("ssh port must be 1-65535")
	}
	name := strings.TrimSpace(c.User)
	if name == "" {
		name = "root"
	}
	home, uid, gid, err := h.HomeOf(name)
	if err != nil {
		return fmt.Errorf("ssh user %q: %w", name, err)
	}
	akPath := filepath.Join(home, ".ssh", "authorized_keys")
	oldAK, akErr := os.ReadFile(akPath)
	if !c.PasswordAuth && len(keys) == 0 && !hasKeys(oldAK) {
		return errors.New("keys-only login needs at least one public key – add your key first")
	}

	var d strings.Builder
	d.WriteString("# Written by MPVPN (admin UI → Settings → SSH). Do not edit: changes are replaced.\n")
	if c.Port != 0 {
		fmt.Fprintf(&d, "Port %d\n", c.Port)
	}
	if c.PasswordAuth {
		d.WriteString("PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n")
	} else {
		d.WriteString("PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\n")
	}
	oldDrop, dropErr := os.ReadFile(h.DropIn)

	// authorized_keys: replace only MPVPN's block, keep the user's own keys
	newAK := replaceBlock(string(oldAK), keys)
	restore := func() {
		if dropErr == nil {
			_ = writeAtomic(h.DropIn, oldDrop, 0o644, -1, -1)
		} else {
			_ = os.Remove(h.DropIn)
		}
		if akErr == nil {
			_ = writeAtomic(akPath, oldAK, 0o600, uid, gid)
		} else {
			_ = os.Remove(akPath)
		}
	}
	if err := os.MkdirAll(filepath.Dir(h.DropIn), 0o755); err != nil {
		return err
	}
	if err := writeAtomic(h.DropIn, []byte(d.String()), 0o644, -1, -1); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(akPath), 0o700); err != nil {
		restore()
		return err
	}
	_ = os.Chown(filepath.Dir(akPath), uid, gid)
	if err := writeAtomic(akPath, []byte(newAK), 0o600, uid, gid); err != nil {
		restore()
		return err
	}
	if out, err := exec.Command(h.Sshd, "-t").CombinedOutput(); err != nil {
		restore()
		return fmt.Errorf("sshd rejected the configuration, nothing changed: %s", strings.TrimSpace(string(out)))
	}
	var rerr error
	for _, cmd := range h.Reload {
		if _, err := exec.LookPath(cmd[0]); err != nil {
			continue
		}
		if out, err := exec.Command(cmd[0], cmd[1:]...).CombinedOutput(); err != nil {
			rerr = fmt.Errorf("%s: %s", strings.Join(cmd, " "), strings.TrimSpace(string(out)))
			continue
		}
		return nil
	}
	if rerr == nil {
		rerr = errors.New("no service manager found to reload sshd")
	}
	return rerr
}

func hasKeys(ak []byte) bool {
	for _, l := range strings.Split(string(ak), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			return true
		}
	}
	return false
}

func replaceBlock(cur string, keys []string) string {
	var keep []string
	in := false
	for _, l := range strings.Split(strings.TrimRight(cur, "\n"), "\n") {
		switch {
		case strings.HasPrefix(l, blockBegin[:20]):
			in = true
		case in && strings.HasPrefix(l, blockEnd):
			in = false
		case !in && l != "":
			keep = append(keep, l)
		}
	}
	if len(keys) > 0 {
		keep = append(keep, blockBegin)
		keep = append(keep, keys...)
		keep = append(keep, blockEnd)
	}
	if len(keep) == 0 {
		return ""
	}
	return strings.Join(keep, "\n") + "\n"
}

func writeAtomic(path string, b []byte, mode os.FileMode, uid, gid int) error {
	tmp := path + ".mpvpn-tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if uid >= 0 {
		_ = os.Chown(tmp, uid, gid)
	}
	return os.Rename(tmp, path)
}

// ManagedKeys returns the keys in MPVPN's block of the user's authorized_keys.
func (h *Host) ManagedKeys(name string) []string {
	if name == "" {
		name = "root"
	}
	home, _, _, err := h.HomeOf(name)
	if err != nil {
		return nil
	}
	b, err := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
	if err != nil {
		return nil
	}
	var out []string
	in := false
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(l, blockBegin[:20]):
			in = true
		case in && strings.HasPrefix(l, blockEnd):
			in = false
		case in && strings.TrimSpace(l) != "":
			out = append(out, l)
		}
	}
	return out
}
