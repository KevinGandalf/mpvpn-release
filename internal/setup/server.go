package setup

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"io"

	"context"
	"encoding/json"
	"fmt"
	"html"

	"github.com/KevinGandalf/mpvpn-Full/internal/tlsutil"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/auth"
	"github.com/KevinGandalf/mpvpn-Full/internal/brand"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"

	"github.com/KevinGandalf/mpvpn-Full/internal/wgquick"
)

type Options struct {
	Addr        string
	OutPath     string
	Reconfigure bool
	// AdminListen and DNSLocal replace the wizard's defaults (":8443",
	// "127.0.0.1:53") on hosts where those ports are taken, e.g. OpenWrt with
	// dnsmasq on port 53.
	AdminListen string
	DNSLocal    string
}

const (
	defaultAdminListen = ":8443"
	defaultDNSLocal    = "127.0.0.1:53"
)

func (o *Options) defaults() {
	if o.AdminListen == "" {
		o.AdminListen = defaultAdminListen
	}
	if o.DNSLocal == "" {
		o.DNSLocal = defaultDNSLocal
	}
}

func Run(opt Options) error {
	if opt.OutPath == "" {
		opt.OutPath = "/etc/mpvpn/config.vault"
	}
	opt.defaults()
	out := config.VaultPath(opt.OutPath)
	if !opt.Reconfigure && !NeedFirstRun(opt.OutPath) {
		return fmt.Errorf("setup already completed (%s) – refuse to run again (use -reconfigure)", doneFile(opt.OutPath))
	}

	addr := listenAddr(opt.Addr)
	pin := randomPIN()
	suggested := randomPassword()
	suggestedAdmin := randomPassword()

	mux := http.NewServeMux()
	mux.HandleFunc("/logo.png", brand.LogoHandler())
	limited := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer") // the PIN is in the address
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // wizard form incl. uplink confs
		}
		mux.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: limited, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second}

	tries := auth.NewLimiter()
	pinOK := func(r *http.Request, got string) (bool, error) {
		client, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			client = r.RemoteAddr
		}
		done, err := tries.Try(client)
		if err != nil {
			return false, err
		}
		ok := subtle.ConstantTimeCompare([]byte(strings.ToUpper(strings.TrimSpace(got))), []byte(pin)) == 1
		done(ok)
		return ok, nil
	}

	gate := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			got := r.URL.Query().Get("pin")
			if got == "" {
				got = r.Header.Get("X-Setup-Pin")
			}
			if got == "" {
				http.Error(w, "setup pin required", http.StatusUnauthorized)
				return
			}
			if ok, err := pinOK(r, got); err != nil {
				http.Error(w, err.Error(), http.StatusTooManyRequests)
				return
			} else if !ok {
				http.Error(w, "setup pin required", http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		got := r.URL.Query().Get("pin")
		if got == "" {
			got = r.Header.Get("X-Setup-Pin")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		ok := false
		if got != "" {
			var err error
			if ok, err = pinOK(r, got); err != nil {
				http.Error(w, err.Error(), http.StatusTooManyRequests)
				return
			}
		}
		if !ok {
			fmt.Fprint(w, pinPageHTML)
			return
		}
		page := strings.NewReplacer(
			"{{PIN}}", pin,
			"{{PASSWORD}}", suggested,
			"{{ADMIN_PASSWORD}}", suggestedAdmin,
			"{{DNS_LOCAL}}", html.EscapeString(opt.DNSLocal),
		).Replace(pageHTML)
		fmt.Fprint(w, page)
	})
	mux.HandleFunc("/api/wgkey", gate(func(w http.ResponseWriter, r *http.Request) {
		priv, pub, err := GenerateWGKey()
		if err != nil {
			jsonErr(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"private_key": priv, "public_key": pub})
	}))
	mux.HandleFunc("/api/checkconf", gate(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Conf string `json:"conf"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
			jsonErr(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wgquick.Check(req.Conf))
	}))
	mux.HandleFunc("/api/password", gate(func(w http.ResponseWriter, r *http.Request) {
		n := 64
		if v := r.URL.Query().Get("n"); v != "" {
			if _, err := fmt.Sscanf(v, "%d", &n); err != nil {
				jsonErr(w, "invalid length", 400)
				return
			}
		}
		pw, err := GenerateVaultPassword(n)
		if err != nil {
			jsonErr(w, err.Error(), 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"password": pw, "length": fmt.Sprintf("%d", n)})
	}))
	mux.HandleFunc("/api/save", gate(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req form
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonErr(w, err.Error(), 400)
			return
		}
		cfg, password, err := req.toConfig()
		if err != nil {
			jsonErr(w, err.Error(), 400)
			return
		}
		cfg.Admin.Listen = opt.AdminListen
		if err := config.SaveVault(cfg, out, password); err != nil {
			jsonErr(w, err.Error(), 400)
			return
		}
		if err := writeEnvFile(out, password); err != nil {
			jsonErr(w, "vault saved but vault.env failed: "+err.Error(), 500)
			return
		}
		if err := markDone(opt.OutPath); err != nil {
			jsonErr(w, "vault.env written but setup lock failed: "+err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status": "ok",
			"path":   out,
			"env":    "vault.env written next to the vault (0600)",
		})
		slog.Info("setup: complete – wizard will not run again", "path", out)
		go func() {
			time.Sleep(250 * time.Millisecond)
			_ = srv.Shutdown(context.Background())
		}()
	}))

	// HTTPS with a one-off self-signed certificate: the wizard carries the
	// vault and admin passwords and the WireGuard private keys, which went
	// over the LAN in clear text before. The browser warns once; the
	// fingerprint printed next to the PIN lets the user check it is ours.
	cert, _, _, err := tlsutil.GenerateSelfSigned()
	if err != nil {
		return fmt.Errorf("setup tls: %w", err)
	}
	fp := sha256.Sum256(cert.Certificate[0])
	fingerprint := strings.ToUpper(hex.EncodeToString(fp[:]))
	plain, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	ln := tls.NewListener(plain, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	url := "https://" + plain.Addr().String() + "/?pin=" + pin
	slog.Info("first-time setup (once only)", "url", url, "out", out, "cert_sha256", fingerprint)
	brand.Print()
	fmt.Fprintf(os.Stderr, "  Setup (once-only)\n  URL:   %s\n  PIN:   %s\n  Vault: %s\n  Cert:  SHA-256 %s\n         (self-signed: the browser warns once – check this fingerprint)\n\n", url, pin, out, groupHex(fingerprint))
	err = srv.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

type form struct {
	Password       string       `json:"password"`
	Password2      string       `json:"password2"`
	AdminPassword  string       `json:"admin_password"`
	AdminPassword2 string       `json:"admin_password2"`
	TUNName        string       `json:"tun_name"`
	TUNMTU         int          `json:"tun_mtu"`
	TUNAddress     string       `json:"tun_address"`
	Strategy       string       `json:"strategy"`
	Listen         string       `json:"listen"`
	ListenToken    string       `json:"listen_token"`
	DNSLocal       string       `json:"dns_local"`
	DNSTunnel      string       `json:"dns_tunnel"`
	CaptureDefault bool         `json:"capture_default_route"`
	Uplinks        []formUplink `json:"uplinks"`
	Rules          []formRule   `json:"rules"`
	Lists          []formList   `json:"lists"`
}

type formUplink struct {
	Name    string `json:"name"`
	Weight  int    `json:"weight"`
	LocalIP string `json:"local_ip"`
	Conf    string `json:"conf"`
}

type formRule struct {
	Domain  string `json:"domain"`
	DstIP   string `json:"dst_ip"`
	DstPort uint16 `json:"dst_port"`
	Proto   uint8  `json:"proto"`
	Uplink  string `json:"uplink"`
}

type formList struct {
	Name    string   `json:"name"`
	Uplink  string   `json:"uplink"`
	Domains []string `json:"domains"`
	IPs     []string `json:"ips"`
}

func (f form) toConfig() (*config.Config, string, error) {
	if f.Password != f.Password2 {
		return nil, "", fmt.Errorf("passwords do not match")
	}
	if len(f.Password) < 8 {
		return nil, "", fmt.Errorf("vault password must be at least 8 characters")
	}
	if f.AdminPassword != f.AdminPassword2 {
		return nil, "", fmt.Errorf("admin passwords do not match")
	}
	adminHash, err := auth.HashPassword(f.AdminPassword)
	if err != nil {
		return nil, "", fmt.Errorf("admin password: %w", err)
	}
	addr, err := netip.ParsePrefix(f.TUNAddress)
	if err != nil {
		return nil, "", fmt.Errorf("tun address: %w", err)
	}
	c := &config.Config{
		TUN:         config.TUNConfig{Name: f.TUNName, MTU: f.TUNMTU, Address: addr, CaptureDefault: f.CaptureDefault},
		Strategy:    f.Strategy,
		Listen:      f.Listen,
		ListenToken: f.ListenToken,
		DNS:         config.DNSConfig{Local: f.DNSLocal, TunnelDNS: f.DNSTunnel},
		Admin: config.AdminConfig{
			Enabled:      true,
			Listen:       defaultAdminListen,
			TLS:          true,
			PasswordHash: adminHash,
		},
	}
	for i, u := range f.Uplinks {
		u.Name = strings.TrimSpace(u.Name)
		u.Conf = wgquick.Repair(u.Conf)
		u.LocalIP = wgquick.Normalize(u.LocalIP)
		// A card left completely empty (e.g. an extra "+ Uplink") is ignored.
		if u.Name == "" && strings.TrimSpace(u.Conf) == "" && strings.TrimSpace(u.LocalIP) == "" {
			continue
		}
		label := u.Name
		if label == "" {
			label = fmt.Sprintf("#%d", i+1)
		}
		if u.Name == "" {
			return nil, "", fmt.Errorf("uplink %s: name missing", label)
		}
		if strings.TrimSpace(u.Conf) == "" {
			return nil, "", fmt.Errorf("uplink %s: WireGuard configuration missing", label)
		}
		if wgquick.Is(u.Conf) {
			if rep := wgquick.Check(u.Conf); !rep.OK {
				for _, is := range rep.Issues {
					// a missing IPv4 Address is fine when local_ip is entered (checked below)
					if is.Level == wgquick.LevelError && !strings.HasPrefix(is.EN, "Address") {
						return nil, "", fmt.Errorf("uplink %s: %s", label, is.EN)
					}
				}
			}
			if _, err := wgquick.Parse(u.Conf); err != nil {
				return nil, "", fmt.Errorf("uplink %s: %w", label, err)
			}
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(u.LocalIP))
		if q, ok := wgquick.LocalIP(u.Conf); ok && (err != nil || strings.TrimSpace(u.LocalIP) == "") {
			ip, err = q, nil
		}
		if err == nil && !ip.Unmap().Is4() {
			err = fmt.Errorf("not IPv4")
		}
		if err != nil {
			return nil, "", fmt.Errorf("uplink %s: local_ip missing or invalid (paste a wg-quick file with an IPv4 Address, or enter it)", label)
		}
		c.Uplinks = append(c.Uplinks, config.UplinkConfig{
			Name: u.Name, Weight: u.Weight, LocalIP: ip.Unmap(), Conf: strings.TrimSpace(u.Conf),
		})
	}
	for _, r := range f.Rules {
		if r.Uplink == "" {
			continue
		}
		c.Rules = append(c.Rules, config.RuleConfig{
			Match:  config.MatchConfig{Domain: r.Domain, DstIP: r.DstIP, DstPort: r.DstPort, Proto: r.Proto},
			Uplink: r.Uplink,
		})
	}
	for _, l := range f.Lists {
		if strings.TrimSpace(l.Name) == "" || strings.TrimSpace(l.Uplink) == "" {
			continue
		}
		if len(l.Domains) == 0 && len(l.IPs) == 0 {
			continue
		}
		c.Lists = append(c.Lists, config.ListConfig{
			Name: l.Name, Uplink: l.Uplink, Domains: l.Domains, IPs: l.IPs,
		})
	}
	return c, f.Password, nil
}

func jsonErr(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// groupHex formats a hex fingerprint as AB:CD:… for reading it out.
func groupHex(h string) string {
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i:min(i+2, len(h))])
	}
	return b.String()
}
