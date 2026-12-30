package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/certs"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/KevinGandalf/mpvpn-Full/internal/web"
)

// certMgr manages the Let's Encrypt certificates of the box (nil without the
// admin database; its methods accept nil).
var certMgr *certs.Manager

func newCertManager(db *store.Store, direct *uplink.Direct) *certs.Manager {
	m := certs.New(db)
	// like the provider assistant: through the tunnels, past them (WAN) when
	// none is up
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := net.Dialer{Timeout: 6 * time.Second}
		c, err := d.DialContext(ctx, network, addr)
		if err != nil && direct != nil {
			return direct.DialContext(ctx, network, addr)
		}
		return c, err
	}
	m.HTTPClient = &http.Client{Timeout: 60 * time.Second, Transport: tr}
	// answers of the HTTP check leave over the WAN, not through the tunnel
	m.Control = func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(stack.PolicyMark))
		})
	}
	return m
}

// parseCertSpec reads 'domains=a,b dns=desec alias=… hook=… use=admin,h3 test=yes'.
func parseCertSpec(spec string) (certs.Cert, error) {
	c := certs.Cert{Challenge: "http"}
	for _, f := range strings.Fields(spec) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			return c, fmt.Errorf("%q: key=value expected", f)
		}
		switch k {
		case "domains":
			c.Domains = strings.Split(v, ",")
		case "dns":
			c.Challenge, c.Provider = "dns", v
		case "alias":
			c.Alias = v
		case "hook":
			c.Challenge, c.Provider, c.Hook = "dns", "hook", v
		case "use":
			c.Use = strings.Split(v, ",")
		case "test":
			c.Staging = v == "yes"
		default:
			return c, fmt.Errorf("%q: unknown (domains, dns, alias, hook, use, test)", k)
		}
	}
	return c, certs.Normalize(&c)
}

// runCertCLI: mpvpn-pro -cert-list | -cert-add SPEC | -cert-renew ID | -cert-remove ID
func runCertCLI(cfgPath, add, renew, remove string) int {
	fail := func(code int, a ...any) int { fmt.Fprintln(os.Stderr, a...); return code }
	cfg, err := config.LoadWithPassword(cfgPath, config.PasswordFromEnv(cfgPath))
	if err != nil {
		return fail(1, "config:", err)
	}
	dbPath := adminDBPath(cfgPath, "")
	if dbPath == "" {
		dbPath = cfg.Admin.DBPath
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return fail(1, "admin database:", err)
	}
	defer db.Close()
	key, err := mpvcrypto.LoadOrCreateMasterKey(cfg.Admin.MasterKey)
	if err != nil {
		return fail(1, "master key:", err)
	}
	db.SetMasterKey(key)
	applyStoredSettings(db, cfg)
	m := certs.New(db)
	switch {
	case add != "":
		c, err := parseCertSpec(add)
		if err != nil {
			return fail(2, err)
		}
		tok := ""
		if c.Challenge == "dns" && c.Provider != "hook" {
			fmt.Fprintln(os.Stderr, "API token of the DNS provider (stdin):")
			b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
			if err != nil {
				return fail(1, err)
			}
			tok = string(b)
		}
		c, notes, err := web.SaveCert(m, db, cfg, c, tok)
		if err != nil {
			return fail(2, err)
		}
		_ = db.LogAudit("create", "certificate", c.ID, strings.Join(c.Domains, ",")+" (shell)")
		fmt.Println(c.ID)
		for _, n := range notes {
			fmt.Fprintln(os.Stderr, "note:", n)
		}
	case renew != "":
		if err := m.Renew(renew); err != nil {
			return fail(2, err)
		}
		_ = db.LogAudit("update", "certificate", renew, "renewal requested from the shell")
	case remove != "":
		if err := m.Delete(remove); err != nil {
			return fail(2, err)
		}
		_ = db.LogAudit("delete", "certificate", remove, "removed from the shell")
	default:
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tDOMAINS\tCHECK\tUSE\tSTATUS\tVALID UNTIL\tRENEWS\tERROR")
		day := func(t time.Time) string {
			if t.IsZero() {
				return "-"
			}
			return t.Local().Format(time.DateOnly)
		}
		for _, s := range m.List() {
			chk := s.Challenge
			if s.Provider != "" {
				chk += ":" + s.Provider
			}
			st := s.Status
			if s.Staging {
				st += " (test)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, strings.Join(s.Domains, ","), chk, strings.Join(s.Use, ","), st, day(s.NotAfter), day(s.RenewAt), s.Error)
		}
		tw.Flush()
		return 0
	}
	for _, pid := range runningMPVPN() {
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
	return 0
}
