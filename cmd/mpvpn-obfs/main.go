// Command mpvpn-obfs disguises a WireGuard connection from a Mac (or a Linux
// laptop) as HTTPS – the counterpart of MPVPN's obfuscation relay on a VPS.
//
// The official WireGuard app keeps doing WireGuard; it just talks to
// 127.0.0.1 instead of the server. mpvpn-obfs carries those datagrams over
// TLS/WebSocket (port 443) to the relay, which hands them to the WireGuard
// server on the VPS.
//
//	mpvpn-obfs -conf mac.conf          # WireGuard file with an [Obfuscation] section
//	mpvpn-obfs -url wss://relay.example.com/secret -token … [-pin …] [-sni …]
//
// With -conf it also writes mac-wireguard.conf (Endpoint = the local
// address, [Obfuscation] removed) to import into the WireGuard app.
// Start mpvpn-obfs first, then activate the tunnel in the WireGuard app.
//
// Its own connection to the relay must not run through the WireGuard tunnel
// (that routes 0.0.0.0/0): on macOS the socket is bound to the physical
// interface (IP_BOUND_IF, chosen at start or -iface en0), on Linux it carries
// wg-quick's fwmark (-mark 51820, needs root).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/obfuscation"
)

var version = "dev"

func main() {
	conf := flag.String("conf", "", "WireGuard file with an [Obfuscation] section (URL, Token, Pin, SNI)")
	rawURL := flag.String("url", "", "relay URL: wss://host[:port]/path or tls://host:443 (instead of -conf)")
	token := flag.String("token", "", "relay token (with -url)")
	pin := flag.String("pin", "", "SHA-256 of the relay certificate, hex (self-signed relay)")
	sni := flag.String("sni", "", "TLS server name (default: the URL's host)")
	listen := flag.String("listen", "127.0.0.1:51821", "local UDP address the WireGuard app sends to")
	out := flag.String("write", "", "with -conf: where to write the WireGuard file for the app (default: <conf>-wireguard.conf, \"-\" = none)")
	iface := flag.String("iface", "auto", "macOS: interface for the relay connection (auto = the current default route)")
	mark := flag.Int("mark", 51820, "Linux: fwmark of the relay connection (wg-quick's, 0 = none)")
	showVer := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *showVer {
		fmt.Println("mpvpn-obfs", version)
		return
	}

	var cfg *obfuscation.ClientConfig
	switch {
	case *conf != "":
		b, err := os.ReadFile(*conf)
		if err != nil {
			log.Fatal(err)
		}
		cfg, err = obfuscation.Parse(string(b))
		if err != nil {
			log.Fatal(err)
		}
		if cfg == nil {
			log.Fatalf("%s has no [Obfuscation] section (URL, Token)", *conf)
		}
		if *out != "-" {
			dst := *out
			if dst == "" {
				dst = strings.TrimSuffix(*conf, filepath.Ext(*conf)) + "-wireguard.conf"
			}
			if err := os.WriteFile(dst, []byte(AppConfig(string(b), *listen)), 0o600); err != nil {
				log.Fatal(err)
			}
			log.Printf("WireGuard file for the app: %s (Endpoint = %s) – import it, then activate it", dst, *listen)
		}
	case *rawURL != "":
		cfg = &obfuscation.ClientConfig{URL: *rawURL, Token: *token, Pin: strings.ReplaceAll(*pin, ":", ""), SNI: *sni, Mode: "always"}
	default:
		flag.Usage()
		os.Exit(2)
	}
	if *pin != "" {
		cfg.Pin = strings.ReplaceAll(*pin, ":", "")
	}
	if *sni != "" {
		cfg.SNI = *sni
	}

	dial, desc, err := relayDialer(*iface, *mark)
	if err != nil {
		log.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("mpvpn-obfs %s: %s ⇄ %s (%s)", version, *listen, cfg.URL, desc)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	f := &Forwarder{Cfg: cfg, Dial: dial, PC: pc}
	f.Run(ctx)
}

// AppConfig turns the WireGuard file into the one for the app: Endpoint is
// the local mpvpn-obfs address, the [Obfuscation] section is removed.
func AppConfig(conf, listen string) string {
	var b strings.Builder
	skip := false
	ep := regexp.MustCompile(`(?i)^\s*endpoint\s*=`)
	for _, l := range strings.Split(strings.ReplaceAll(conf, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") {
			skip = strings.EqualFold(t, "[obfuscation]")
		}
		if skip {
			continue
		}
		if ep.MatchString(l) {
			l = "Endpoint = " + listen
		}
		b.WriteString(l + "\n")
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// Forwarder moves datagrams between the local UDP socket and the relay,
// reconnecting with backoff.
type Forwarder struct {
	Cfg  *obfuscation.ClientConfig
	Dial obfuscation.DialFunc
	PC   net.PacketConn

	mu     sync.Mutex
	conn   *obfuscation.Conn
	client net.Addr // the WireGuard app's socket (last sender)
	wake   chan struct{}
}

func (f *Forwarder) current() *obfuscation.Conn {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conn
}

// Run blocks until ctx ends.
func (f *Forwarder) Run(ctx context.Context) {
	f.wake = make(chan struct{}, 1)
	go func() { <-ctx.Done(); f.PC.Close(); f.drop(f.current()) }()
	go f.relayLoop(ctx)
	buf := make([]byte, 65535)
	for {
		n, addr, err := f.PC.ReadFrom(buf)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
				log.Printf("local socket: %v", err)
			}
			return
		}
		f.mu.Lock()
		f.client = addr
		c := f.conn
		f.mu.Unlock()
		if c == nil {
			select { // (re)connect now; the datagram is dropped, WireGuard retries
			case f.wake <- struct{}{}:
			default:
			}
			continue
		}
		if err := c.WriteDatagram(buf[:n]); err != nil {
			f.drop(c)
		}
	}
}

func (f *Forwarder) drop(c *obfuscation.Conn) {
	if c == nil {
		return
	}
	f.mu.Lock()
	if f.conn == c {
		f.conn = nil
	}
	f.mu.Unlock()
	_ = c.Close()
}

// relayLoop keeps one relay connection and delivers what comes back.
func (f *Forwarder) relayLoop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		c, err := obfuscation.Dial(dctx, f.Cfg, f.Dial)
		cancel()
		if err != nil {
			log.Printf("relay: %v – retry in %s", err, backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			case <-f.wake:
			}
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = time.Second
		f.mu.Lock()
		f.conn = c
		f.mu.Unlock()
		log.Printf("relay connected")
		for {
			p, err := c.ReadDatagram()
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("relay closed: %v – reconnecting", err)
				}
				f.drop(c)
				break
			}
			f.mu.Lock()
			to := f.client
			f.mu.Unlock()
			if to != nil {
				_, _ = f.PC.WriteTo(p, to)
			}
		}
	}
}
