package fremd

import (
	"os"
	"path/filepath"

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
type Step struct {
	Args []string
	OKIf string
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
			Ready:      []string{cli, "status"},
			ReadyMatch: "Status: Connected",
			DNS:        c.DNS,
			Secret:     c.Token,
			Path:       []string{filepath.Join(root, "usr", "bin"), filepath.Join(root, "usr", "sbin")},
		}
		// the Nord libraries ask for "libsqlite3.so" (Alpine: sqlite-libs has .so.0)
		p.RunDirs = []string{"nordvpn"} // its socket; the init script would create it
		p.Links = []Bind{{Src: "/usr/lib/libsqlite3.so.0", Dst: filepath.Join(root, "usr", "lib", "nordvpn", "libsqlite3.so")}}
		if shim := filepath.Join(BinDir, ShimName); fileExists(shim) {
			p.Env = append(p.Env, "LD_PRELOAD="+shim)
		}
		if p.DNS == "" {
			p.DNS = "103.86.96.100" // NordVPN's resolver inside the tunnel
		}
		p.Up = []Step{
			{Args: []string{cli, "set", "analytics", "off"}, OKIf: "already"},
			{Args: []string{cli, "set", "notify", "off"}, OKIf: "already"},
			{Args: []string{cli, "set", "autoconnect", "off"}, OKIf: "already"},
			// MPVPN's kill switch (in the namespace) replaces Nord's
			{Args: []string{cli, "set", "killswitch", "off"}, OKIf: "already"},
		}
		if c.Token != "" {
			p.Up = append([]Step{{Args: []string{cli, "login", "--token", c.Token}, OKIf: "already logged in"}}, p.Up...)
		}
		if c.Protocol == "nordwhisper" {
			// NordWhisper and post-quantum encryption exclude each other
			p.Up = append(p.Up, Step{Args: []string{cli, "set", "pq", "off"}, OKIf: "already"})
		}
		if c.Protocol != "" {
			p.Up = append(p.Up, Step{Args: []string{cli, "set", "protocol", c.Protocol}, OKIf: "already"})
		}
		conn := []string{cli, "connect"}
		if c.Location != "" {
			conn = append(conn, c.Location)
		}
		p.Up = append(p.Up, Step{Args: conn, OKIf: "already connected"})
		return p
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
