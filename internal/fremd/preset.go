package fremd

import (
	_ "embed"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/statedir"
)

// Where clients and their data live. The clients are not part of MPVPN (they
// are the providers' own, non-free programs): the admin installs them below
// BinDir (docs/fremd-client.md). DataDir keeps a client's login and settings
// per uplink, RunDir is its /run (sockets, pid files; tmpfs).
var (
	BinDir  = filepath.Join(statedir.Dir(), "fremd", "bin")
	DataDir = filepath.Join(statedir.Dir(), "fremd")
	RunDir  = "/run/mpvpn-fremd"
)

// ShimName is the small LD_PRELOAD library (contrib/fremd/glibcshim.c) that
// adds the two glibc functions gcompat lacks for the NordVPN client.
const ShimName = "libmpvpn-glibcshim.so"

// Step is one command of the client's control program. OKIf: output that
// counts as success although the exit code is not 0 ("already logged in").
// Stdin: what the command reads (answers to a question it may ask);
// empty: nothing (end of input).
type Step struct {
	Args  []string
	OKIf  string
	Stdin string
}

// Bind is a bind mount in the client's private mount namespace.
type Bind struct {
	Src, Dst string
}

// Plan is how one client is run.
type Plan struct {
	Mode   string   // "socks" or "tun"
	Socks  string   // socks mode: the client's SOCKS5 server in the namespace
	Daemon []string // the long-running process (foreground)
	Env    []string // extra environment
	Binds  []Bind
	Setup  []Step // before each start of the daemon; failures are logged only
	Up     []Step // after the daemon started, retried until all succeed
	// Ready (tun mode): the client is connected when this command's output
	// contains ReadyMatch. Empty: the health probe alone decides.
	Ready      []string
	ReadyMatch string
	DNS        string   // tun mode: resolver inside the tunnel
	Secret     string   // removed from logged output
	Path       []string // where "mpvpn -client-run" looks for the client's programs
	// Links are symlinks created before the start where missing (Dst → Src),
	// e.g. an unversioned library name a glibc client asks for.
	Links []Bind
	// RunDirs are created in the client's /run before it starts.
	RunDirs []string
	// Seed: directories copied into the data directory when missing there
	// (files the package ships where the data directory is mounted).
	Seed []Bind
	// Prepare writes the client's files once the namespace exists; iface is
	// the namespace's veth (the client's way out).
	Prepare func(iface string) error
	// Login is the command that starts an interactive login and prints a
	// link for the browser (admin UI: "Anmelden"). LoginNeeded: client
	// output that says the client is not logged in.
	Login       []string
	LoginNeeded string
	// Glibc: the client is linked against glibc (on musl it needs gcompat).
	Glibc bool
	// KeyExchange reads the key exchange from the output of Ready (tun
	// mode): name and whether it is post-quantum; "" when unknown.
	KeyExchange func(readyOut string) (string, bool)
	// FixedKX/FixedPQ: the key exchange the protocol itself fixes.
	FixedKX string
	FixedPQ bool
}

// nordKX reads "Protocol: NordLynx" and "Post-quantum VPN: Enabled" from
// "nordvpn status".
func nordKX(out string) (string, bool) {
	var proto, pq string
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "protocol":
			proto = strings.TrimSpace(v)
		case "post-quantum vpn":
			pq = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if proto == "" {
		return "", false
	}
	if pq == "enabled" {
		return proto + " + ML-KEM (post-quantum)", true
	}
	return proto, false
}

func uplinkDir(name string) string { return filepath.Join(DataDir, "uplink-"+name) }
func runDir(name string) string    { return filepath.Join(RunDir, name) }

// PlanFor builds the plan of an uplink's client.
func PlanFor(name string, c *Config) Plan {
	data := uplinkDir(name)
	switch c.Preset {
	case "adguard":
		bin := c.Binary
		if bin == "" {
			bin = filepath.Join(BinDir, "adguardvpn-cli")
		}
		p := Plan{
			Mode:  "socks",
			Socks: "127.0.0.1:1080",
			Env:   []string{"HOME=" + data},
			Path:  []string{filepath.Dir(bin)},
			Setup: []Step{
				{Args: []string{bin, "config", "set-mode", "socks"}},
				{Args: []string{bin, "config", "set-socks-host", "127.0.0.1"}},
				{Args: []string{bin, "config", "set-socks-port", "1080"}},
				{Args: []string{bin, "config", "set-crash-reporting", "off"}},
				{Args: []string{bin, "config", "set-telemetry", "off"}},
			},
		}
		if c.Protocol != "" {
			p.Setup = append(p.Setup, Step{Args: []string{bin, "config", "set-protocol", c.Protocol}})
		}
		// --boot: the client reconnects by itself, endlessly; -4: IPv6 is off
		p.Daemon = []string{bin, "connect", "--no-fork", "--boot", "-y", "-4"}
		if c.Location != "" {
			p.Daemon = append(p.Daemon, "-l", c.Location)
		} else {
			p.Daemon = append(p.Daemon, "-f")
		}
		p.Login = []string{bin, "login"}
		p.LoginNeeded = "not logged in"
		return p
	case "nordvpn":
		root := c.Binary
		if root == "" {
			root = filepath.Join(BinDir, "nordvpn")
		}
		cli := filepath.Join(root, "usr", "bin", "nordvpn")
		p := Plan{
			Mode:   "tun",
			Daemon: []string{filepath.Join(root, "usr", "sbin", "nordvpnd")},
			Env:    []string{"HOME=" + data, "LD_LIBRARY_PATH=/usr/lib/nordvpn"},
			// the daemon expects its libraries and state at fixed places
			Binds: []Bind{
				{Src: filepath.Join(root, "usr", "lib", "nordvpn"), Dst: "/usr/lib/nordvpn"},
				{Src: data, Dst: "/var/lib/nordvpn"},
			},
			Ready:       []string{cli, "status"},
			ReadyMatch:  "Status: Connected",
			KeyExchange: nordKX,
			DNS:         c.DNS,
			Secret:      c.Token,
			Path:        []string{filepath.Join(root, "usr", "bin"), filepath.Join(root, "usr", "sbin")},
		}
		// the Nord libraries ask for "libsqlite3.so" (Alpine: sqlite-libs has .so.0)
		p.RunDirs = []string{"nordvpn"} // its socket; the init script would create it
		p.Links = []Bind{{Src: "/usr/lib/libsqlite3.so.0", Dst: filepath.Join(root, "usr", "lib", "nordvpn", "libsqlite3.so")}}
		// countries, servers, the OpenVPN template: shipped below
		// /var/lib/nordvpn, where the data directory is mounted
		p.Seed = []Bind{{Src: filepath.Join(root, "var", "lib", "nordvpn", "data"), Dst: filepath.Join(data, "data")}}
		p.Glibc = true
		if shim := ShimPath(); shim != "" {
			p.Env = append(p.Env, "LD_PRELOAD="+shim)
		}
		if p.DNS == "" {
			p.DNS = "103.86.96.100" // NordVPN's resolver inside the tunnel
		}
		// "set analytics off" first: it also answers the client's consent
		// question, which every other command (login included) asks until it
		// is answered – with no terminal the client then loops on
		// "Please answer with yes/no" until it is killed.
		p.Up = []Step{
			{Args: []string{cli, "set", "analytics", "off"}, OKIf: "already", Stdin: "n\n"},
			{Args: []string{cli, "set", "notify", "off"}, OKIf: "already"},
			{Args: []string{cli, "set", "autoconnect", "off"}, OKIf: "already"},
			// MPVPN's kill switch (in the namespace) replaces Nord's
			{Args: []string{cli, "set", "killswitch", "off"}, OKIf: "already"},
		}
		if c.Token != "" {
			// after the analytics step (the consent question), before the rest
			login := Step{Args: []string{cli, "login", "--token", c.Token}, OKIf: "already logged in", Stdin: "n\n"}
			p.Up = append([]Step{p.Up[0], login}, p.Up[1:]...)
		}
		if c.Protocol == "nordwhisper" {
			// NordWhisper and post-quantum encryption exclude each other
			p.Up = append(p.Up, Step{Args: []string{cli, "set", "pq", "off"}, OKIf: "already"})
		}
		if c.Protocol != "" {
			p.Up = append(p.Up, Step{Args: []string{cli, "set", "protocol", c.Protocol}, OKIf: "already"})
		}
		if c.Protocol == "" || strings.EqualFold(c.Protocol, "nordlynx") {
			// NordLynx: post-quantum key exchange on (after the protocol –
			// Nord allows it only with NordLynx)
			p.Up = append(p.Up, Step{Args: []string{cli, "set", "pq", "on"}, OKIf: "already"})
		}
		conn := []string{cli, "connect"}
		if c.Location != "" {
			conn = append(conn, c.Location)
		}
		p.Up = append(p.Up, Step{Args: conn, OKIf: "already connected"})
		return p
	case "surfshark":
		return surfsharkPlan(name, c, data)
	default: // custom
		return Plan{
			Mode:   c.Mode,
			Socks:  c.Socks,
			Daemon: c.Start,
			Env:    []string{"HOME=" + data},
			DNS:    c.DNS,
			Path:   []string{filepath.Dir(c.Start[0])},
		}
	}
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// Surfshark: Dausos (Surfshark's open protocol, github.com/surfshark/dausos)
// with Surfshark's command-line client dausos-cli. Values from the dausos
// README ("Connecting to Surfshark's servers").
const (
	surfsharkPort  = 17000
	surfsharkALPN  = "dausos-pq/1"
	surfsharkLabel = "some_sort_of_shared_secret_v1"
	surfsharkDNS   = "162.252.172.57"
)

// surfsharkRoot is Surfshark's ML-DSA-87 root certificate from the dausos
// repository (SHA-256 fingerprint 34:CF:5B:8B:…:8F:93:E9, checked by a test).
//
//go:embed surfshark-ml-dsa-root.pem
var surfsharkRoot []byte

// SurfsharkServer is the server of a Location ("de-fra" →
// "de-fra.prod.surfshark.com").
func SurfsharkServer(loc string) string {
	if strings.Contains(loc, ".") {
		return loc
	}
	return loc + ".prod.surfshark.com"
}

func surfsharkPlan(name string, c *Config, data string) Plan {
	bin := c.Binary
	if bin == "" {
		bin = filepath.Join(BinDir, "dausos-cli")
	}
	dns := c.DNS
	if dns == "" {
		dns = surfsharkDNS
	}
	stub := filepath.Join(data, "bin")
	p := Plan{
		Mode:   "tun",
		Daemon: []string{bin, "-options", filepath.Join(data, "options.json"), "-auth", filepath.Join(data, "auth.json")},
		// dausos-cli sets DNS with resolvectl; the namespace has its own
		// resolv.conf, so a stub that does nothing stands in for it
		Env:    []string{"HOME=" + data, "PATH=" + stub + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		DNS:    dns,
		Secret: c.Password,
		Path:   []string{filepath.Dir(bin)},
		Glibc:  true,
		// Dausos speaks only its post-quantum variant with Surfshark
		// (ALPN dausos-pq/1, server certificate under an ML-DSA-87 root)
		FixedKX: "Dausos " + surfsharkALPN + " (post-quantum)",
		FixedPQ: true,
	}
	p.Prepare = func(iface string) error {
		if err := os.MkdirAll(stub, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(stub, "resolvectl"), []byte("#!/bin/sh\n# MPVPN: DNS is set by the namespace's resolv.conf\nexit 0\n"), 0o755); err != nil {
			return err
		}
		root := filepath.Join(data, "surfshark-ml-dsa-root.pem")
		if err := os.WriteFile(root, surfsharkRoot, 0o644); err != nil {
			return err
		}
		opts, _ := json.MarshalIndent(map[string]any{
			"server_hostname":   SurfsharkServer(c.Location),
			"server_port":       surfsharkPort,
			"alpn":              []string{surfsharkALPN},
			"pqs_root_file":     root,
			"shared_aead_label": surfsharkLabel,
			"gateway_interface": iface,
			"dns":               []string{dns},
			"firewall":          false, // MPVPN's kill switch in the namespace
			"tun_name":          "dausos0",
		}, "", "  ")
		if err := os.WriteFile(filepath.Join(data, "options.json"), opts, 0o600); err != nil {
			return err
		}
		auth, _ := json.Marshal(map[string]string{"username": c.Username, "password": c.Password})
		return os.WriteFile(filepath.Join(data, "auth.json"), auth, 0o600)
	}
	return p
}
