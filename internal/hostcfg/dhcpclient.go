package hostcfg

import (
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// WAN DHCP-client identity (Netz-Fingerprint, item 2)
//
// On Alpine the WAN gets its address from BusyBox udhcpc, started by
// ifupdown-ng. Two things identify the box there: the host name (ifupdown-ng
// sends the system host name as option 12 by default) and the client
// identifier (udhcpc sends option 61 = the MAC). udhcpc also sends its
// version as vendor class (option 60, "udhcp 1.37.0").
//
// MPVPN writes two small files per interface into DHCPDir:
//
//	<iface>.opts      extra udhcpc arguments (client-ID, vendor class)
//	<iface>.hostname  the host name to send; an empty file sends none
//
// and /etc/network/interfaces reads them when the interface comes up:
//
//	iface eth0 inet dhcp
//	  udhcpc-opts "$(cat /etc/mpvpn/dhcp/$IFACE.opts 2>/dev/null)"
//	  dhcp-hostname $(/usr/local/bin/mpvpn-dhcp-hostname)
//
// (ifupdown-ng evaluates both values in the shell, $IFACE included, but keeps
// only the first word of dhcp-hostname – hence the helper script
// mpvpn-dhcp-hostname, which prints the file or the system host name.
// Without the files the defaults apply.) The RAM-disk writes these lines itself
// (mpvpn-netcfg). The files are configuration, not runtime state: they stay
// when MPVPN stops or crashes – so they must always be valid udhcpc input –
// and are removed only when the feature is switched off. They are written at
// boot before networking by `mpvpn-pro -fingerprint-boot` (OpenRC service
// mpvpn-fingerprint), so the very first DHCP request already carries the
// neutral identity.

// DHCPClient is the desired WAN DHCP-client identity.
type DHCPClient struct {
	Interface    string // WAN interface (the file names)
	Hostname     string // neutral host name (used when SendHostname)
	SendHostname bool   // false: send no host name at all
	ClientID     string // "" = udhcpc default (the MAC), "none", hex (0x…/even hex) or a token
	VendorClass  string // "" = udhcpc default; a single word replaces "udhcp <version>"
}

// DHCPHost writes the files. Dir and the hostname command are fields so tests
// run without root.
type DHCPHost struct {
	Dir          string     // directory for <iface>.opts / <iface>.hostname
	SetHostname  [][]string // command(s) to set the transient host name ("%s" = name)
	HostnameFile string     // the persistent host name (restored on stop)
	mu           sync.Mutex
	prevHost     string
}

// DefaultDHCP is the real host configuration.
var DefaultDHCP = &DHCPHost{
	Dir:          "/etc/mpvpn/dhcp",
	SetHostname:  [][]string{{"hostname", "%s"}},
	HostnameFile: "/etc/hostname",
}

const dhcpHeaderMark = "MPVPN fingerprint"

// UdhcpcOpts returns the extra udhcpc arguments (never the host name, which
// ifupdown-ng adds from <iface>.hostname). The result is evaluated by
// ifupdown-ng as words, so it never contains quotes or empty arguments.
func (c DHCPClient) UdhcpcOpts() string {
	var opts []string
	switch id := strings.TrimSpace(c.ClientID); {
	case id == "":
	case id == "none":
		opts = append(opts, "-C") // udhcpc: do not send a client identifier
	default:
		opts = append(opts, "-x 0x3d:"+clientIDHex(id))
	}
	if v := strings.TrimSpace(c.VendorClass); v != "" {
		opts = append(opts, "-V "+v)
	}
	return strings.Join(opts, " ")
}

// clientIDHex: hex given as 0x… or as an even-length hex string is used as
// is (first byte = type); any other token is sent as type 0 + its bytes.
func clientIDHex(id string) string {
	if h, ok := strings.CutPrefix(strings.ToLower(id), "0x"); ok {
		return h
	}
	if isHexString(id) && len(id)%2 == 0 {
		return strings.ToLower(id)
	}
	return "00" + hex.EncodeToString([]byte(id))
}

// HostnameValue is the content of <iface>.hostname: the neutral name, or
// empty to send none.
func (c DHCPClient) HostnameValue() string {
	if c.SendHostname {
		return strings.TrimSpace(c.Hostname)
	}
	return ""
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

// ValidClientID reports whether a client-ID setting can be turned into
// udhcpc arguments (used by config validation).
func ValidClientID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" || id == "none" {
		return nil
	}
	if h, ok := strings.CutPrefix(strings.ToLower(id), "0x"); ok {
		if !isHexString(h) || len(h)%2 != 0 || len(h) < 4 {
			return fmt.Errorf("dhcp_client_id %q: 0x needs an even number of hex digits (type byte + data)", id)
		}
		return nil
	}
	for _, r := range id {
		if r <= ' ' || r == '"' || r == '\'' || r == '\\' || r == '$' || r == '`' || r > '~' {
			return fmt.Errorf("dhcp_client_id %q: use a plain word (letters, digits, - _ . :) or 0x<hex>", id)
		}
	}
	return nil
}

// ValidWord checks a value that ends up as one unquoted word in the shell
// (host name, vendor class).
func ValidWord(name, v string) error {
	for _, r := range v {
		if !(r == '-' || r == '_' || r == '.' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return fmt.Errorf("%s %q: only letters, digits, '-', '_' and '.'", name, v)
		}
	}
	return nil
}

func (h *DHCPHost) paths(iface string) (opts, host string) {
	return filepath.Join(h.Dir, iface+".opts"), filepath.Join(h.Dir, iface+".hostname")
}

// Apply writes the identity files for c.Interface (atomically) and sets the
// transient host name to the neutral one when it is sent.
func (h *DHCPHost) Apply(c DHCPClient) error {
	if c.Interface == "" {
		return fmt.Errorf("fingerprint: interface missing for the DHCP-client identity")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := os.MkdirAll(h.Dir, 0o755); err != nil {
		return err
	}
	optsPath, hostPath := h.paths(c.Interface)
	// The files are read by the shell with $(cat …): a comment line would
	// become arguments, so the marker lives in a separate file.
	if err := writeAtomic(filepath.Join(h.Dir, "README"), []byte("# Written by "+dhcpHeaderMark+" (mpvpn-pro). Referenced from /etc/network/interfaces; removed when the feature is off.\n"), 0o644, -1, -1); err != nil {
		return err
	}
	if err := writeAtomic(optsPath, []byte(c.UdhcpcOpts()+"\n"), 0o644, -1, -1); err != nil {
		return err
	}
	if err := writeAtomic(hostPath, []byte(c.HostnameValue()+"\n"), 0o644, -1, -1); err != nil {
		return err
	}
	if name := c.HostnameValue(); name != "" {
		if h.prevHost == "" {
			h.prevHost = h.persistentHostname()
		}
		if err := h.runSetHostname(name); err != nil {
			return err
		}
	}
	return nil
}

// Remove deletes the identity files (feature switched off).
func (h *DHCPHost) Remove() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := os.Stat(filepath.Join(h.Dir, "README")); err != nil {
		return // never created by MPVPN
	}
	_ = os.RemoveAll(h.Dir)
}

// RestoreHostname puts the persistent host name back as transient host name
// (MPVPN stops). The files stay: they are configuration.
func (h *DHCPHost) RestoreHostname() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.prevHost != "" {
		_ = h.runSetHostname(h.prevHost)
		h.prevHost = ""
	}
}

func (h *DHCPHost) persistentHostname() string {
	if h.HostnameFile != "" {
		if b, err := os.ReadFile(h.HostnameFile); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	if s, err := os.Hostname(); err == nil {
		return s
	}
	return ""
}

// Referenced reports whether the interfaces file reads the identity files.
func Referenced(interfacesFile string) bool {
	b, err := os.ReadFile(interfacesFile)
	return err == nil && strings.Contains(string(b), "/etc/mpvpn/dhcp/")
}

func (h *DHCPHost) runSetHostname(name string) error {
	var firstErr error
	for _, cmd := range h.SetHostname {
		argv := make([]string, len(cmd))
		for i, a := range cmd {
			argv[i] = strings.ReplaceAll(a, "%s", name)
		}
		if _, err := exec.LookPath(argv[0]); err != nil {
			continue
		}
		if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s: %s", strings.Join(argv, " "), strings.TrimSpace(string(out)))
			}
			continue
		}
		return nil
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("no command found to set the hostname")
	}
	return firstErr
}
