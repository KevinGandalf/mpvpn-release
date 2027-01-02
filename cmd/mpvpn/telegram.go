package main

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/tgproxy"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
)

// Telegram proxy (docs/telegram-proxy.md): SOCKS5 for the devices in the
// road-warrior tunnel, and Telegram's WEB proxy behind the HTTPS camouflage.

type telegramProxy struct {
	socks      *tgproxy.Socks
	web        *tgproxy.Web
	spool      atomic.Pointer[stack.Pool]
	wpool      atomic.Pointer[stack.Pool]
	webProblem atomic.Pointer[string]
}

// tgProxy is the running proxy, for the panic action (nil before the start).
var tgProxy atomic.Pointer[telegramProxy]

func newTelegramProxy(ing *stack.Ingress) *telegramProxy {
	t := &telegramProxy{}
	t.spool.Store(&stack.Pool{})
	t.wpool.Store(&stack.Pool{})
	dial := func(p *atomic.Pointer[stack.Pool]) tgproxy.Dial {
		return func(src netip.Addr, dst netip.AddrPort) (net.Conn, func(), error) {
			return ing.DialPool(src, dst, *p.Load())
		}
	}
	t.socks, t.web = tgproxy.NewSocks(dial(&t.spool)), tgproxy.NewWeb(dial(&t.wpool))
	tgProxy.Store(t)
	return t
}

func (t *telegramProxy) Close() {
	t.socks.Close()
	t.web.Close()
}

// apply brings both sides in line with c. When the SOCKS5 side does not run,
// c.Telegram is changed so that the firewall keeps its port closed.
func (t *telegramProxy) apply(c *config.Config, db *store.Store) {
	tc := c.Telegram.WithDefaults()
	pool := func(p config.TelegramPool) *stack.Pool {
		return &stack.Pool{Uplinks: p.Uplinks, Ordered: p.Ordered, Fallback: p.Fallback}
	}
	vp, wp := pool(tc.VPN), pool(tc.Web)
	t.spool.Store(vp)
	t.wpool.Store(wp)

	so := tgproxy.SocksOptions{Enabled: tc.SOCKS() && !stack.Panicked(), Port: tc.Port, LAN: tc.LAN, Idle: c.Limits.TCPIdleTimeout,
		Pool: fmt.Sprintf("%+v", *vp), PortUsedBy: c.TelegramPortUsedBy(),
		LANAllowed: func(src netip.Addr) bool { e := vlan.Current().Lookup(src); return e == nil || !e.Isolate }}
	if r := c.RoadWarrior.WithDefaults(); r.Enabled {
		so.Tunnel, _ = netip.ParsePrefix(r.Address)
	}
	if !so.Tunnel.IsValid() && !so.LAN {
		so.Enabled = false // nobody could reach it
	}
	if err := t.socks.Apply(so); err != nil {
		slog.Error("telegram proxy: SOCKS5 not running", "error", err)
		so.Enabled = false
	}

	problem := ""
	wo := tgproxy.WebOptions{Enabled: tc.WebOn() && db != nil && !stack.Panicked(), Idle: c.Limits.TCPIdleTimeout, Pool: fmt.Sprintf("%+v", *wp)}
	if wo.Enabled {
		if problem = c.TelegramWebProblem(); problem == "" {
			wo.Host = c.RoadWarrior.HTTP3.Domain
			var err error
			if wo.Path, err = tgproxy.Path(db); err == nil {
				var l []tgproxy.Entry
				if l, err = tgproxy.Entries(db); err == nil {
					for _, e := range l {
						wo.Access = append(wo.Access, tgproxy.Access{Name: e.Name, Key: e.Key, Expires: e.Expires})
					}
				}
			}
			if err != nil {
				slog.Error("telegram proxy: accesses not readable", "error", err)
				problem = "db"
			}
		}
		wo.Enabled = problem == ""
	}
	t.webProblem.Store(&problem)
	t.web.Apply(wo)

	if !so.Enabled {
		switch tc.Mode {
		case "vpn":
			c.Telegram.Mode = "off"
		case "both":
			c.Telegram.Mode = "web"
		}
	}
}

// Status for the admin UI.
func (t *telegramProxy) Status() map[string]any {
	p := ""
	if s := t.webProblem.Load(); s != nil {
		p = *s
	}
	list, refused := t.web.Status()
	return map[string]any{"socks": t.socks.Status(), "web_problem": p, "web_access": list, "web_refused": refused}
}

// guardTelegram opens the SOCKS5 port for the road-warrior tunnel and keeps
// it closed for everyone else (the LAN only when it is allowed).
func guardTelegram(g *stack.InputGuard, c *config.Config) {
	t := c.Telegram.WithDefaults()
	if !t.SOCKS() {
		return
	}
	g.TCP = append(g.TCP, t.Port)
	g.Telegram, g.TelegramLAN = t.Port, t.LAN
	if r := c.RoadWarrior.WithDefaults(); r.Enabled {
		if a, err := netip.ParsePrefix(r.Address); err == nil {
			g.TelegramAddr = a.Addr()
		}
	}
}

// runTelegramCLI: mpvpn-pro -tg-add NAME [-tg-days N] | -tg-list | -tg-remove NAME
func runTelegramCLI(cfgPath, add, remove string, days int) int {
	cfg, db, code := openAdminDB(cfgPath)
	if db == nil {
		return code
	}
	defer db.Close()
	fail := func(err error) int { fmt.Fprintln(os.Stderr, err); return 2 }
	switch {
	case add != "":
		path, err := tgproxy.Path(db)
		if err != nil {
			return fail(err)
		}
		e, err := tgproxy.AddEntry(db, add, days)
		if err != nil {
			return fail(err)
		}
		_ = db.LogAudit("create", "telegram", e.Name, "Telegram proxy access added from the shell")
		host := strings.ToLower(cfg.RoadWarrior.HTTP3.Domain)
		if host == "" {
			host = "YOUR-DOMAIN"
		}
		fmt.Println(tgproxy.WebLink(host, path, e.Key))
		fmt.Fprintln(os.Stderr, "link shown once: open it on the phone or computer with Telegram")
		if !cfg.Telegram.WebOn() {
			fmt.Fprintln(os.Stderr, "note: access from outside is off – mpvpn-pro -set tg_mode=web (or both)")
		}
		if p := cfg.TelegramWebProblem(); p != "" {
			fmt.Fprintln(os.Stderr, "note: "+telegramProblemText[p])
		}
	case remove != "":
		if err := tgproxy.RemoveEntry(db, remove); err != nil {
			return fail(err)
		}
		_ = db.LogAudit("delete", "telegram", remove, "Telegram proxy access removed from the shell")
		fmt.Println("removed", remove)
	default:
		t := cfg.Telegram.WithDefaults()
		lan := ""
		if t.LAN {
			lan = ", also from the LAN"
		}
		fmt.Printf("telegram proxy: %s, SOCKS5 port %d%s\n", t.Mode, t.Port, lan)
		fmt.Printf("tunnels: vpn %s, web %s\n", config.SettingValue(cfg, "tg_vpn_uplinks"), config.SettingValue(cfg, "tg_web_uplinks"))
		if p := cfg.TelegramWebProblem(); t.WebOn() && p != "" {
			fmt.Println("access from outside not ready: " + telegramProblemText[p])
		}
		l, err := tgproxy.Entries(db)
		if err != nil {
			return fail(err)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ACCESS\tADDED\tUNTIL")
		for _, e := range l {
			until := "–"
			if !e.Expires.IsZero() {
				until = e.Expires.Local().Format(time.DateOnly)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", e.Name, e.Created.Local().Format(time.DateOnly), until)
		}
		tw.Flush()
		return 0
	}
	for _, pid := range runningMPVPN() {
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
	return 0
}

var telegramProblemText = map[string]string{
	"rw":     "the road-warrior access is off – mpvpn-pro -set rw_wg=yes",
	"h3":     "the HTTP/3 access is off – mpvpn-pro -set rw_h3=yes",
	"https":  "the website over TCP is off – mpvpn-pro -set rw_h3_https=yes",
	"port":   "Telegram needs port 443 – mpvpn-pro -set rw_h3_port=443",
	"domain": "a domain with a real certificate is missing – mpvpn-pro -set rw_h3_domain=…",
}
