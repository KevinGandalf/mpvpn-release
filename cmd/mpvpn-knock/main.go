// mpvpn-knock sends one heartbeat for the MPVPN paranoid mode. It is the
// same as "mpvpn-pro -knock", as a small program for the machines that do the
// knocking (macOS, a phone with Termux, a VPS):
//
//	mpvpn-knock [-key KEY | -key-file F] imaps://box.example[:993]
//	MPVPN_KNOCK_KEY=… mpvpn-knock submission://box.example
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/paranoid"
)

func main() {
	key := flag.String("key", "", "knock key (base64); default $MPVPN_KNOCK_KEY")
	keyFile := flag.String("key-file", "", "file with the knock key")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: mpvpn-knock [-key KEY | -key-file F] imaps://host[:port]   (imap, imaps, smtp, submission, dns)")
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	k := *key
	if k == "" {
		k = os.Getenv("MPVPN_KNOCK_KEY")
	}
	if k == "" && *keyFile != "" {
		b, err := os.ReadFile(*keyFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		k = strings.TrimSpace(string(b))
	}
	kb, err := paranoid.ParseKey(k)
	if err != nil {
		fmt.Fprintln(os.Stderr, "knock key missing or invalid")
		os.Exit(1)
	}
	if err := paranoid.Knock(flag.Arg(0), kb); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("knock sent to", flag.Arg(0))
}
