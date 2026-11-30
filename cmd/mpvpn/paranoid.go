package main

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/paranoid"
	"github.com/KevinGandalf/mpvpn-Full/internal/statedir"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/tlsutil"
)

// paranoidAction: "lockdown" or "wipe" (updated live with the settings).
var paranoidAction atomic.Value

func setParanoidAction(a string) { paranoidAction.Store(a) }
func paranoidWipe() bool         { v, _ := paranoidAction.Load().(string); return v == "wipe" }

// paranoidKeyName is the encrypted admin-database secret holding the knock key.
const paranoidKeyName = "paranoid_key"

// newParanoid starts the paranoid-mode guard (listeners only while enabled).
func newParanoid(fire func()) *paranoid.Guard {
	var cert *tls.Certificate
	if c, _, _, err := tlsutil.GenerateSelfSigned(); err == nil {
		cert = &c
	}
	return paranoid.New(statedir.Dir(), cert, fire)
}

// paranoidConfig maps emergency.paranoid (+ the key from the config or the
// admin database) to the guard.
func paranoidConfig(cfg *config.Config, db *store.Store) paranoid.Config {
	p := cfg.Emergency.Paranoid.WithDefaults()
	iv, _ := config.ParseLongDuration(p.Interval)
	grace, _ := config.ParseLongDuration(p.StartGrace)
	keyStr := p.Key
	if keyStr == "" && db != nil {
		keyStr, _ = db.GetSecret(paranoidKeyName)
	}
	var key []byte
	if keyStr != "" {
		k, err := paranoid.ParseKey(keyStr)
		if err != nil {
			slog.Warn("paranoid: bad knock key", "error", err)
		}
		key = k
	}
	return paranoid.Config{Enabled: p.Enabled, Interval: iv, StartGrace: grace, Protocols: p.Protocols,
		Bind: p.Bind, Ports: p.Ports, Key: key}
}

// runKnock: mpvpn-pro -knock imaps://host[:port] – one heartbeat for the
// paranoid mode. Key: -knock-key, MPVPN_KNOCK_KEY or -knock-key-file.
func runKnock(target, key, keyFile string) int {
	if key == "" {
		key = os.Getenv("MPVPN_KNOCK_KEY")
	}
	if key == "" && keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		key = strings.TrimSpace(string(b))
	}
	k, err := paranoid.ParseKey(key)
	if err != nil {
		fmt.Fprintln(os.Stderr, "knock key missing or invalid (-knock-key, MPVPN_KNOCK_KEY or -knock-key-file)")
		return 1
	}
	if err := paranoid.Knock(target, k); err != nil {
		fmt.Fprintf(os.Stderr, "knock %s: %v\n", target, err)
		return 1
	}
	fmt.Println("knock sent to", target)
	return 0
}
