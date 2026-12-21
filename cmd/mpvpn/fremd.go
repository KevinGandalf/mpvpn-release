package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"

	"github.com/KevinGandalf/mpvpn-Full/internal/fremd"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/statedir"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// Client uplinks (docs/fremd-client.md): the providers' own Linux clients in
// network namespaces. The uplinks start them; main only keeps the host
// firewall for their namespaces current.
func initClients() {
	uplink.OnClientFirewall = func(ifaces []string) {
		if err := stack.SetClients(ifaces, statedir.Dir()); err != nil {
			slog.Error("client uplinks: firewall", "error", err)
		}
	}
}

// runClientCLI runs a command in the namespace of a running client uplink
// with the terminal attached (log in to AdGuard VPN, ask NordVPN for its
// status). The command's exit code is returned.
func runClientCLI(name string, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: mpvpn -client-run UPLINK -- COMMAND [ARGS…]   e.g. mpvpn -client-run adguard-de -- adguardvpn-cli login")
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "-client-run needs root")
		return 1
	}
	err := fremd.RunCLI(name, args, os.Stdin, os.Stdout, os.Stderr)
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mpvpn:", err)
		return 1
	}
	return 0
}
