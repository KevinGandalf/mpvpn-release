package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/KevinGandalf/mpvpn-Full/internal/fremd"
	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/transport"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/auth"
	"github.com/KevinGandalf/mpvpn-Full/internal/backup"
	"github.com/KevinGandalf/mpvpn-Full/internal/brand"
	"github.com/KevinGandalf/mpvpn-Full/internal/certs"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
	"github.com/KevinGandalf/mpvpn-Full/internal/dns"
	"github.com/KevinGandalf/mpvpn-Full/internal/geo"
	"github.com/KevinGandalf/mpvpn-Full/internal/logging"
	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
	"github.com/KevinGandalf/mpvpn-Full/internal/paranoid"
	"github.com/KevinGandalf/mpvpn-Full/internal/presets"
	"github.com/KevinGandalf/mpvpn-Full/internal/providers"
	"github.com/KevinGandalf/mpvpn-Full/internal/rotation"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/tailnet"
	"github.com/KevinGandalf/mpvpn-Full/internal/tlsutil"
	"github.com/KevinGandalf/mpvpn-Full/internal/updater"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"

	"github.com/KevinGandalf/mpvpn-Full/internal/openvpn"
	"github.com/KevinGandalf/mpvpn-Full/internal/wgquick"
)

// AdminServer is the full admin web server with HTTPS, auth, and CRUD.
type AdminServer struct {
	backups      *backup.Scheduler
	version      string
	buildTime    string
	commit       string
	configPath   string
	store        *store.Store
	auth         *auth.Manager
	twofa        *auth.TwoFactor
	apply        *liveApply
	uplinks      *uplink.Set
	global       *metrics.Counter
	strategy     string
	strategyName func() string
	// setupPIN guards /api/auth/setup while no admin password exists, so
	// the first visitor on the LAN cannot claim the admin account. It is
	// only shown in the log / console (root), like the first-run wizard's.
	setupPIN   atomic.Value // string
	dnsHandler *dns.Handler
	srv        *http.Server
	useTLS     bool
	certFile   string
	keyFile    string
	running    *config.Config // effective config the process started with
	lnMu       sync.Mutex
	ln         net.Listener
	addr       string
	done       chan struct{}
	// ApplyHost changes host services (admin listener, sshd, firewall) for
	// a settings update; an error rejects the update.
	applyHost func(next *config.Config) error
	// onPanic performs the emergency/lockdown action (kill switch closed,
	// uplinks torn down, and on the appliance the RAM wipe + poweroff). The
	// web package never imports process internals, so main.go provides it.
	onPanic func() error
	// deadman is the live dead-man switch (nil: not available).
	deadman Deadman
	// paranoid is the paranoid-mode guard (nil: not available).
	paranoid    *paranoid.Guard
	rotator     *rotation.Rotator
	mgmt        *mgmtwg.Server
	tailnet     Tailnet
	rw          *mgmtwg.Server
	h3          HTTP3Access
	obfsBuiltIn bool
	obfsPin     func() string
	dhcp        *dhcp.Manager
	network     NetworkRuntime
	ipv6        IPv6Watch
	leaks       leakState
	providers   *providers.Manager
	templates   *presets.Remote
	direct      *uplink.Direct
	geo         *geo.Locator
	// logRing reads the in-memory log ring buffer for GET /api/logs. nil when
	// no ring is installed.
	logRing *logging.RingHandler

	// Callback to apply changes live
	OnConfigChange func()

	updater  *updater.Updater
	osUpdate OSUpdate
	webProxy WebProxy
	telegram TelegramProxy
	certs    *certs.Manager
}

type AdminConfig struct {
	Store      *store.Store
	Auth       *auth.Manager
	Uplinks    *uplink.Set
	Global     *metrics.Counter
	Strategy   string
	DNSHandler *dns.Handler
	UseTLS     bool
	CertFile   string
	KeyFile    string
	// Running is the effective config at startup: shown on the settings page
	// for keys without a stored value and used to validate edits.
	Running  *config.Config
	OnChange func()
	// StrategyName reports the balancing strategy in effect (it changes on
	// live-apply); nil falls back to Strategy.
	StrategyName func() string
	// Templates syncs the Split DNS templates (nil: built-in only).
	Templates *presets.Remote
	// Direct is the WAN target (map, WAN device); Geo locates exits (nil: off).
	Direct *uplink.Direct
	Geo    *geo.Locator
	// ApplyHost applies admin_listen and ssh_* right away (see handleSettings).
	ApplyHost func(next *config.Config) error
	// OnPanic runs the emergency/lockdown action for POST /api/panic: close
	// the kill switch, tear down uplinks and, on the ramdisk appliance, wipe
	// RAM secrets and power off. The web package stays free of process
	// internals, so main.go wires the real action here (mirror ApplyHost).
	OnPanic func() error
	// Deadman is the live dead-man switch (interval, last check-in, check-in).
	Deadman Deadman
	// Paranoid is the paranoid-mode guard (knock heartbeat).
	Paranoid *paranoid.Guard
	// Rotation is the VPN connection rotation (nil: not available).
	Rotation *rotation.Rotator
	// Mgmt is the management WireGuard (nil: no admin database).
	Mgmt *mgmtwg.Server
	// Tailnet is the Tailscale/Headscale exit node (nil: not available).
	Tailnet Tailnet
	// RoadWarrior is the road-warrior WireGuard access (nil: no admin database).
	RoadWarrior *mgmtwg.Server
	// HTTP3 is the road-warrior access hidden as HTTP/3 (nil: none).
	HTTP3 HTTP3Access
	// ObfsBuiltIn: this binary contains obfuscation (-tags obfs).
	ObfsBuiltIn bool
	// ObfsPin: certificate fingerprint of the running relay ("" = none/ACME).
	ObfsPin func() string
	// DHCP is the DHCP server (nil: not available).
	DHCP *dhcp.Manager
	// Network runs VLANs and the client discovery (nil: not available).
	Network NetworkRuntime
	// IPv6 watches for routers that hand out IPv6; with it the device leak
	// test is on (nil: neither, as on the RAM-disk image).
	IPv6 IPv6Watch
	// Providers is the provider assistant (nil: not available).
	Providers *providers.Manager
	// LogRing is the in-memory log ring buffer read by GET /api/logs (nil:
	// the endpoint reports an empty list).
	LogRing *logging.RingHandler
	// BackupDir keeps automatic backups ("": none); ConfigPath is the
	// config file put into backups; Version goes into their manifest.
	BackupDir  string
	ConfigPath string
	Version    string
	// BuildTime and Commit describe the running build (bottom-right badge).
	BuildTime string
	Commit    string
	// Updater checks for and installs new releases (nil: no update API).
	Updater *updater.Updater
	// OSUpdate updates the operating system (nil: not available).
	OSUpdate OSUpdate
	// Proxy is the web proxy (nil: not available).
	Proxy WebProxy
	// Telegram is the Telegram proxy (nil: not available).
	Telegram TelegramProxy
	// Certs manages the Let's Encrypt certificates (nil: not available).
	Certs *certs.Manager
}

func NewAdmin(cfg AdminConfig) *AdminServer {
	a := &AdminServer{
		store:          cfg.Store,
		auth:           cfg.Auth,
		twofa:          auth.NewTwoFactor(cfg.Store, "MPVPN"),
		apply:          newLiveApply(),
		uplinks:        cfg.Uplinks,
		global:         cfg.Global,
		strategy:       cfg.Strategy,
		dnsHandler:     cfg.DNSHandler,
		useTLS:         cfg.UseTLS,
		certFile:       cfg.CertFile,
		keyFile:        cfg.KeyFile,
		running:        cfg.Running,
		OnConfigChange: cfg.OnChange,
		strategyName:   cfg.StrategyName,
		templates:      cfg.Templates,
		direct:         cfg.Direct,
		geo:            cfg.Geo,
		applyHost:      cfg.ApplyHost,
		onPanic:        cfg.OnPanic,
		certs:          cfg.Certs,
		deadman:        cfg.Deadman,
		paranoid:       cfg.Paranoid,
		rotator:        cfg.Rotation,
		mgmt:           cfg.Mgmt,
		tailnet:        cfg.Tailnet,
		rw:             cfg.RoadWarrior,
		h3:             cfg.HTTP3,
		obfsBuiltIn:    cfg.ObfsBuiltIn,
		obfsPin:        cfg.ObfsPin,
		dhcp:           cfg.DHCP,
		network:        cfg.Network,
		ipv6:           cfg.IPv6,
		providers:      cfg.Providers,
		logRing:        cfg.LogRing,
		version:        cfg.Version,
		buildTime:      cfg.BuildTime,
		commit:         cfg.Commit,
		configPath:     cfg.ConfigPath,
		updater:        cfg.Updater,
		osUpdate:       cfg.OSUpdate,
		webProxy:       cfg.Proxy,
		telegram:       cfg.Telegram,
	}
	if cfg.BackupDir != "" {
		a.backups = backup.NewScheduler(cfg.BackupDir, a.makeBackup)
		a.loadBackupAuto()
	}
	return a
}

func (s *AdminServer) Start(addr string) error {
	if !s.auth.HasPassword() {
		pin := newSetupPIN()
		s.setupPIN.Store(pin)
		slog.Warn("admin: no admin password yet – open /setup on the admin port and enter this PIN", "addr", addr, "pin", pin)
		fmt.Fprintf(os.Stderr, "\n  MPVPN admin setup\n  Open https://<this host>%s/setup\n  PIN:  %s\n\n", addr, pin)
	}
	mux := http.NewServeMux()

	// License activation
	mux.HandleFunc("/logo.png", brand.LogoHandler())

	// Public pages
	mux.HandleFunc("/login", s.handleLoginPage)
	mux.HandleFunc("/setup", s.handleSetupPage)

	// Auth API
	mux.HandleFunc("/api/auth/login", s.handleLogin)
	mux.HandleFunc("/api/auth/logout", s.handleLogout)
	mux.HandleFunc("/api/auth/setup", s.handleSetup)
	mux.HandleFunc("/api/auth/password", s.handleChangePassword)
	mux.HandleFunc("/api/auth/2fa", s.handle2FA)
	mux.HandleFunc("/api/auth/webauthn/login/begin", s.handleWebAuthnLoginBegin)
	mux.HandleFunc("/api/auth/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	mux.HandleFunc("/api/twofa", s.handleTwoFAStatus)
	mux.HandleFunc("/api/twofa/totp/begin", s.handleTOTPBegin)
	mux.HandleFunc("/api/twofa/totp/confirm", s.handleTOTPConfirm)
	mux.HandleFunc("/api/twofa/totp/disable", s.handleTOTPDisable)
	mux.HandleFunc("/api/twofa/webauthn/register/begin", s.handleWebAuthnRegBegin)
	mux.HandleFunc("/api/twofa/webauthn/register/finish", s.handleWebAuthnRegFinish)
	mux.HandleFunc("/api/twofa/webauthn/", s.handleWebAuthnDelete)

	// Protected API
	mux.HandleFunc("/api/uplinks", s.handleUplinks)
	mux.HandleFunc("/api/uplinks/import", s.handleUplinkImport)
	mux.HandleFunc("/api/uplinks/ipsec", s.handleIPsecUplink)
	mux.HandleFunc("/api/uplinks/ipsec/test", s.handleIPsecUplink)
	mux.HandleFunc("/api/uplinks/", s.handleUplinkByID)
	mux.HandleFunc("/api/clients/packages", s.handleClientPackages)
	mux.HandleFunc("/api/clients/login", s.handleClientLogin)
	mux.HandleFunc("/api/rules", s.handleRules)
	mux.HandleFunc("/api/rules/", s.handleRuleByID)
	mux.HandleFunc("/api/lists", s.handleLists)
	mux.HandleFunc("/api/lists/", s.handleListByID)
	mux.HandleFunc("/api/templates/split-dns", s.handleTemplates)
	mux.HandleFunc("/api/templates/split-dns/refresh", s.handleTemplatesRefresh)
	mux.HandleFunc("/api/settings", s.handleSettings)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/map", s.handleMap)
	mux.HandleFunc("/api/dns/top", s.handleDNSTop)
	mux.HandleFunc("/api/sinkhole", s.handleSinkhole)
	mux.HandleFunc("/api/sinkhole/stats", s.handleSinkholeStats)
	mux.HandleFunc("/api/sinkhole/check", s.handleSinkholeCheck)
	mux.HandleFunc("/api/sinkhole/refresh", s.handleSinkholeRefresh)
	mux.HandleFunc("/api/sinkhole/pause", s.handleSinkholePause)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/update", s.handleUpdate)
	mux.HandleFunc("/api/update/check", s.handleUpdateCheck)
	mux.HandleFunc("/api/update/apply", s.handleUpdateApply)
	mux.HandleFunc("/api/osupdate", s.handleOSUpdate)
	mux.HandleFunc("/api/osupdate/", s.handleOSUpdateAction)
	mux.HandleFunc("/api/backup", s.handleBackup)
	mux.HandleFunc("/api/backup/restore", s.handleBackupRestore)
	mux.HandleFunc("/api/backup/auto", s.handleBackupAuto)
	mux.HandleFunc("/api/backup/run", s.handleBackupRun)
	mux.HandleFunc("/api/backup/files/", s.handleBackupFile)
	mux.HandleFunc("/api/backup/keypair", s.handleBackupKeypair)
	mux.HandleFunc("/api/dhcp", s.handleDHCP)
	mux.HandleFunc("/api/proxy", s.handleProxy)
	mux.HandleFunc("/api/telegram", s.handleTelegram)
	mux.HandleFunc("/api/telegram/access", s.handleTelegramAccess)
	mux.HandleFunc("/api/telegram/device", s.handleTelegramDevice)
	mux.HandleFunc("/api/proxy/cache", s.handleProxyCache)
	mux.HandleFunc("/api/certificates", s.handleCerts)
	mux.HandleFunc("/api/certificates/renew", s.handleCertRenew)
	mux.HandleFunc("/api/network", s.handleNetwork)
	mux.HandleFunc("/api/network/scan", s.handleNetworkScan)
	mux.HandleFunc("/api/network/history", s.handleNetworkHistory)
	mux.HandleFunc("/api/network/settings", s.handleNetworkSettings)
	mux.HandleFunc("/api/network/device-uplink", s.handleDeviceUplink)
	mux.HandleFunc("/api/network/known", s.handleNetworkKnown)
	mux.HandleFunc("/api/vlans", s.handleVLANs)
	mux.HandleFunc("/api/providers", s.handleProviders)
	mux.HandleFunc("/api/providers/account", s.handleProviderAccount)
	mux.HandleFunc("/api/providers/locations", s.handleProviderLocations)
	mux.HandleFunc("/api/providers/servers", s.handleProviderServers)
	mux.HandleFunc("/api/providers/uplinks", s.handleProviderUplinks)
	mux.HandleFunc("/api/providers/refresh", s.handleProviderManaged)
	mux.HandleFunc("/api/providers/managed", s.handleProviderManaged)
	mux.HandleFunc("/api/providers/mullvad/socks", s.handleMullvadSOCKS)
	mux.HandleFunc("/api/vlans/leases", s.handleVLANLeases)
	mux.HandleFunc("/api/dhcp/enabled", s.handleDHCPEnabled)
	mux.HandleFunc("/api/dhcp/leases", s.handleDHCPLeases)
	mux.HandleFunc("/api/dhcp/leases/", s.handleDHCPLeases)
	mux.HandleFunc("/api/dhcp/static", s.handleDHCPStatic)
	mux.HandleFunc("/api/dhcp/static/", s.handleDHCPStatic)
	mux.HandleFunc("/api/dhcp/scan", s.handleDHCPScan)
	mux.HandleFunc("/assets/world.json", s.handleWorld)
	mux.HandleFunc("/api/audit", s.handleAudit)
	mux.HandleFunc("/api/leaktest", s.handleLeakTest)
	mux.HandleFunc("/leaktest", s.handleLeakPage)
	mux.HandleFunc("/api/leaktest/device", s.handleLeakDeviceStart)
	mux.HandleFunc("/api/leaktest/device/result", s.handleLeakDeviceResult)
	mux.HandleFunc("/api/leaktest/lan", s.handleLeakLAN)
	mux.HandleFunc("/api/leaktest/ipv6", s.handleLeakIPv6)
	mux.HandleFunc("/api/panic", s.handlePanic)
	mux.HandleFunc("/api/deadman", s.handleDeadman)
	mux.HandleFunc("/api/paranoid", s.handleParanoid)
	mux.HandleFunc("/api/rotation", s.handleRotation)
	mux.HandleFunc("/api/mgmtwg", s.handleMgmt)
	mux.HandleFunc("/api/mgmtwg/devices", s.handleMgmtDevices)
	mux.HandleFunc("/api/tailscale", s.handleTailscale)
	mux.HandleFunc("/api/tailscale/key", s.handleTailscaleKey)
	mux.HandleFunc("/api/tailscale/logout", s.handleTailscaleLogout)
	mux.HandleFunc("/api/roadwarrior", s.handleRW)
	mux.HandleFunc("/api/roadwarrior/devices", s.handleRWDevices)
	mux.HandleFunc("/api/roadwarrior/h3link", s.handleRWH3Link)
	mux.HandleFunc("/api/rotation/now", s.handleRotationNow)
	mux.HandleFunc("/api/rotation/peers", s.handleRotationPeers)
	mux.HandleFunc("/api/obfuscation", s.handleObfuscation)
	mux.HandleFunc("/api/obfuscation/uplink", s.handleObfuscationUplink)
	mux.HandleFunc("/api/obfuscation/client", s.handleObfuscationClient)
	mux.HandleFunc("/api/paranoid/key", s.handleParanoidKey)
	mux.HandleFunc("/api/apply/confirm", s.handleApplyConfirm)

	// Prometheus (public for scraping)
	mux.HandleFunc("/api/vault/export", s.handleVaultExport)
	mux.HandleFunc("/api/vault/import", s.handleVaultImport)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/api/health", s.handleHealth)

	// SPA
	mux.HandleFunc("/", s.handleSPA)

	// Wrap with auth middleware
	publicPaths := []string{"/api/health", "/logo.png",
		"/api/auth/2fa", "/api/auth/webauthn/login/begin", "/api/auth/webauthn/login/finish"}
	publicPaths = append(publicPaths, leakPublicPaths...)
	handler := s.hsts(securityHeaders(csrfProtect(s.auth.Middleware(mux, publicPaths))))

	gatedHandler := limitBody(handler)

	s.srv = &http.Server{
		Addr:         addr,
		Handler:      gatedHandler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	if s.useTLS {
		tlsCfg, err := s.getTLSConfig()
		if err != nil {
			return fmt.Errorf("TLS config: %w", err)
		}
		s.srv.TLSConfig = tlsCfg
	}
	s.done = make(chan struct{})
	if err := s.listen(addr); err != nil {
		return err
	}
	slog.Info("admin: server started", "addr", addr, "tls", s.useTLS)
	<-s.done
	return http.ErrServerClosed
}

// listen opens addr and serves on it; the previous listener (if any) is
// closed shortly after, so a port change from the UI still answers the
// request that made it.
func (s *AdminServer) listen(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.lnMu.Lock()
	old := s.ln
	s.ln, s.addr = ln, addr
	s.lnMu.Unlock()
	go func() {
		var err error
		if s.useTLS {
			err = s.srv.ServeTLS(ln, s.certFile, s.keyFile)
		} else {
			err = s.srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			slog.Error("admin: listener stopped", "addr", ln.Addr().String(), "error", err)
		}
	}()
	if old != nil {
		time.AfterFunc(2*time.Second, func() { _ = old.Close() })
	}
	return nil
}

// Rebind moves the admin UI to another address without a restart: the new
// port is opened first (an error leaves everything as it was), the old one
// closes two seconds later.
func (s *AdminServer) Rebind(addr string) error {
	s.lnMu.Lock()
	cur := s.addr
	s.lnMu.Unlock()
	if addr == cur || s.srv == nil {
		return nil
	}
	if err := s.listen(addr); err != nil {
		return fmt.Errorf("admin_listen %s: %w", addr, err)
	}
	slog.Info("admin: moved to new address", "from", cur, "to", addr)
	return nil
}

func (s *AdminServer) Shutdown(ctx context.Context) error {
	if s.srv == nil {
		return nil
	}
	err := s.srv.Shutdown(ctx)
	if s.done != nil {
		select {
		case <-s.done:
		default:
			close(s.done)
		}
	}
	return err
}

func (s *AdminServer) getTLSConfig() (*tls.Config, error) {
	cfg, certFile, keyFile, err := tlsutil.LoadOrGenerate(s.certFile, s.keyFile)
	if err != nil {
		return nil, err
	}
	s.certFile = certFile
	s.keyFile = keyFile
	// A managed certificate for the name in the address bar; by IP address or
	// another name (nil) the certificate from the files stays in use.
	cfg.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		return s.certs.For(certs.UseAdmin, h.ServerName), nil
	}
	return cfg, nil
}

// --- Auth Handlers ---

func (s *AdminServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := s.auth.CheckPassword(clientIP(r), req.Password); err != nil {
		jsonError(w, err.Error(), http.StatusUnauthorized)
		return
	}
	// Failures are only forgotten after a complete login (completeLogin).
	// Second factor, if enrolled: no session cookie yet – the client completes
	// the pending login with a TOTP code or a security key.
	if s.twofa != nil && s.twofa.Enabled() {
		pending := s.twofa.NewPending()
		jsonOK(w, map[string]any{"status": "2fa", "pending": pending, "methods": s.twofa.Methods()})
		return
	}
	s.completeLogin(w, r)
}

// handleChangePassword: POST {"current": "...", "new": "..."} (logged in).
func (s *AdminServer) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request", http.StatusBadRequest)
		return
	}
	token, err := s.auth.ChangePassword(clientIP(r), req.Current, req.New)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	auth.SetSessionCookie(w, token, s.useTLS)
	_ = s.store.LogAudit("update", "admin", "0", "password changed")
	jsonOK(w, map[string]string{"status": "ok"})
}

// clientIP is the TCP peer address (the admin UI is not meant to sit behind
// a proxy, so forwarding headers are not trusted).
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *AdminServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("mpvpn_session")
	if err == nil {
		s.auth.Logout(cookie.Value)
	}
	auth.ClearSessionCookie(w)
	jsonOK(w, map[string]string{"status": "ok"})
}

func (s *AdminServer) handleSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.auth.HasPassword() {
		jsonError(w, "already configured", http.StatusConflict)
		return
	}
	var req struct {
		Password string `json:"password"`
		PIN      string `json:"pin"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request", http.StatusBadRequest)
		return
	}
	client := clientIP(r)
	done, err := s.auth.Try(client)
	if err != nil {
		jsonError(w, err.Error(), http.StatusTooManyRequests)
		return
	}
	pin := strings.ToUpper(strings.TrimSpace(req.PIN))
	want, _ := s.setupPIN.Load().(string)
	right := want != "" && subtle.ConstantTimeCompare([]byte(pin), []byte(want)) == 1
	done(right)
	if !right {
		jsonError(w, "wrong setup PIN (see the MPVPN log or console)", http.StatusForbidden)
		return
	}
	if err := s.auth.SetPassword(req.Password); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.setupPIN.Store("")
	// Auto-login after setup
	token, _ := s.auth.Login(req.Password)
	auth.SetSessionCookie(w, token, s.useTLS)
	jsonOK(w, map[string]string{"status": "ok"})
}

// --- Uplink Handlers ---

func (s *AdminServer) handleUplinks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		uplinks, err := s.store.ListUplinks()
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Mask conf field for security
		for i := range uplinks {
			uplinks[i].Type = uplinkType(uplinks[i].Conf)
			uplinks[i].Conf = "***"
		}
		jsonOK(w, uplinks)
	case http.MethodPost:
		var req struct {
			store.UplinkRow
			Certs []certFile `json:"certs"` // OpenVPN: ca.crt, client.crt, client.key …
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		u := req.UplinkRow
		conf, warnings, err := addCertFiles(u.Conf, req.Certs)
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		u.Conf = conf
		fillLocalIP(&u)
		if err := checkUplinkRow(&u); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		// "type" from the Verbindung form: the conf must be that kind
		if want := strings.TrimSpace(u.Type); want != "" {
			if got := uplinkType(u.Conf); got != want {
				jsonError(w, fmt.Sprintf("this is a %s configuration, not %s – use the %s section", typeLabel(got), typeLabel(want), typeLabel(got)), http.StatusBadRequest)
				return
			}
		}
		if runsProgram(u.Conf, "") && !s.confirmPassword(w, r) {
			return
		}
		id, err := s.store.CreateUplink(&u)
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.notifyChange()
		jsonOK(w, map[string]any{"id": id, "warnings": warnings})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AdminServer) handleUplinkByID(w http.ResponseWriter, r *http.Request) {
	idStr := r.URL.Path[len("/api/uplinks/"):]
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		jsonError(w, "invalid id", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		u, err := s.store.GetUplink(id)
		if err != nil {
			jsonError(w, "not found", http.StatusNotFound)
			return
		}
		// ?conf=1: the whole config with the private key masked (edit form);
		// ?conf=reveal: including the key (logged in the audit log).
		switch r.URL.Query().Get("conf") {
		case "1":
			u.Conf = maskConf(u.Conf)
		case "reveal":
			if !s.confirmPassword(w, r) {
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			_ = s.store.LogAudit("reveal", "uplink", strconv.FormatInt(id, 10), u.Name+": private key shown")
		default:
			u.Conf = "***"
		}
		jsonOK(w, u)
	case http.MethodPut:
		// Partial update: only the fields sent change. The UI's "edit" sends
		// just {"weight": n}; decoding that into a zero row used to wipe the
		// name and local_ip and disable the uplink.
		u, err := s.store.GetUplink(id)
		if err != nil {
			jsonError(w, "not found", http.StatusNotFound)
			return
		}
		prevConf := u.Conf
		u.Conf = ""
		req := struct {
			*store.UplinkRow
			Certs []certFile `json:"certs"` // OpenVPN: new certificate/key files
		}{UplinkRow: u}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		u.ID = id
		if strings.TrimSpace(u.Conf) == "" || u.Conf == "***" {
			u.Conf = "" // keep the stored conf
		} else {
			u.Conf = unmaskConf(u.Conf, prevConf)
		}
		var warnings []string
		if u.Conf != "" || len(req.Certs) > 0 {
			conf := u.Conf
			if conf == "" {
				conf = prevConf
			}
			if u.Conf, warnings, err = addCertFiles(conf, req.Certs); err != nil {
				jsonError(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		fillLocalIP(u)
		check := *u
		if check.Conf == "" {
			check.Conf = prevConf
		}
		if err := checkUplinkRow(&check); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		if runsProgram(check.Conf, prevConf) && !s.confirmPassword(w, r) {
			return
		}
		if err := s.store.UpdateUplink(u); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.notifyChange()
		jsonOK(w, map[string]any{"status": "updated", "warnings": warnings})
	case http.MethodDelete:
		if err := s.store.DeleteUplink(id); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.notifyChange()
		jsonOK(w, map[string]string{"status": "deleted"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// --- Rule Handlers ---

func (s *AdminServer) handleRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rules, err := s.store.ListRules()
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		jsonOK(w, rules)
	case http.MethodPost:
		var rule store.RuleRow
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if err := s.validateRule(&rule); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		id, err := s.store.CreateRule(&rule)
		if err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.notifyChange()
		jsonOK(w, map[string]int64{"id": id})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// Request body limits. Without them a single unauthenticated request (e.g. a
// huge login body) could make the process allocate far beyond its memory
// limit and get OOM-killed.
const (
	maxBodyDefault = 256 << 10 // JSON API requests
	maxBodyAuth    = 4 << 10   // login, logout, setup
	maxBodyVault   = 16 << 20  // vault import
)

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			limit := int64(maxBodyDefault)
			switch {
			case strings.HasPrefix(r.URL.Path, "/api/auth/"):
				limit = maxBodyAuth
			case r.URL.Path == "/api/vault/import", r.URL.Path == "/api/backup/restore":
				limit = maxBodyVault
			case r.URL.Path == "/api/uplinks/import":
				limit = 8 << 20
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

// validateRule rejects rules the engine could never match (no criteria, bad
// dst_ip/proto/port) or that point at an uplink that does not exist, instead of
// storing them silently.
func (s *AdminServer) validateRule(r *store.RuleRow) error {
	r.DstIP = strings.TrimSpace(r.DstIP)
	r.SrcIP = strings.TrimSpace(r.SrcIP)
	r.Domain = strings.TrimSpace(r.Domain)
	r.UplinkName = strings.TrimSpace(r.UplinkName)
	if r.DstPort < 0 || r.DstPort > 65535 {
		return fmt.Errorf("invalid dst_port %d", r.DstPort)
	}
	if r.Proto < 0 || r.Proto > 255 {
		return fmt.Errorf("invalid proto %d", r.Proto)
	}
	m := config.MatchConfig{SrcIP: r.SrcIP, DstIP: r.DstIP, Domain: r.Domain, DstPort: uint16(r.DstPort), Proto: uint8(r.Proto)}
	if err := config.ValidateMatch(m); err != nil {
		return err
	}
	if r.UplinkName == "" {
		return fmt.Errorf("uplink_name is required")
	}
	if !s.knownUplinks()[r.UplinkName] {
		return fmt.Errorf("unknown uplink %q", r.UplinkName)
	}
	return nil
}

func (s *AdminServer) handleRuleByID(w http.ResponseWriter, r *http.Request) {
	idStr := r.URL.Path[len("/api/rules/"):]
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		jsonError(w, "invalid id", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodPut:
		var rule store.RuleRow
		if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		rule.ID = id
		if err := s.validateRule(&rule); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := s.store.UpdateRule(&rule); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.notifyChange()
		jsonOK(w, map[string]string{"status": "updated"})
	case http.MethodDelete:
		if err := s.store.DeleteRule(id); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.notifyChange()
		jsonOK(w, map[string]string{"status": "deleted"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// --- Settings / Status / Audit ---

func (s *AdminServer) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		settings := map[string]string{}
		var restart []string
		for _, key := range config.SettingKeys {
			val, _ := s.store.GetSetting(key)
			if val == "" && s.running != nil {
				val = config.SettingValue(s.running, key)
			}
			settings[key] = val
			if config.SettingNeedsRestart(key) {
				restart = append(restart, key)
			}
		}
		settings["restart_keys"] = strings.Join(restart, ",")
		jsonOK(w, settings)
	case http.MethodPut:
		var req map[string]string
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		delete(req, "restart_keys") // echoed back by the UI, not a setting
		// Validate everything before storing anything.
		var probe config.Config
		if s.running != nil {
			probe = *s.running
		}
		var restart []string
		if _, ok := req["vlans"]; ok {
			jsonError(w, "change VLANs on the Netzwerk page (PUT /api/vlans): it checks that you cannot lock yourself out", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req["mgmt_wg_lan"]) == "no" {
			jsonError(w, "lock the admin UI to the management tunnel under Remote access (it checks that a device is connected)", http.StatusBadRequest)
			return
		}
		for key, val := range req {
			if err := config.ApplySetting(&probe, key, val); err != nil {
				jsonError(w, err.Error(), http.StatusBadRequest)
				return
			}
			if config.SettingNeedsRestart(key) && s.running != nil && strings.TrimSpace(val) != config.SettingValue(s.running, key) {
				restart = append(restart, key)
			}
		}
		if !s.confirmSettings(w, r, req) {
			return
		}
		hostChange := false
		for key, val := range req {
			if config.HostSettings[key] {
				cur, _ := s.store.GetSetting(key)
				if strings.TrimSpace(val) != cur {
					hostChange = true
				}
			}
		}
		if hostChange && s.applyHost != nil {
			// apply the stored values plus this update, as they will be
			next := probe
			if s.running != nil {
				next = *s.running
			}
			for _, key := range config.SettingKeys {
				v, ok := req[key]
				if !ok {
					v, _ = s.store.GetSetting(key)
				}
				_ = config.ApplySetting(&next, key, v)
			}
			if err := s.applyHost(&next); err != nil {
				jsonError(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		// Live-Apply with rollback: snapshot the keys about to change before
		// writing them, so a value that cuts the admin off can be reverted.
		var rollbackToken string
		if timeout, ok := confirmTimeout(r); ok {
			changed := make([]string, 0, len(req))
			for key := range req {
				changed = append(changed, key)
			}
			rollbackToken = s.armRollback(changed, timeout)
		}
		for key, val := range req {
			if err := s.store.SetSetting(key, strings.TrimSpace(val)); err != nil {
				jsonError(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		s.notifyChange()
		resp := map[string]interface{}{"status": "saved", "restart_required": restart}
		if rollbackToken != "" {
			resp["rollback_token"] = rollbackToken
		}
		jsonOK(w, resp)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *AdminServer) handleAudit(w http.ResponseWriter, r *http.Request) {
	entries, err := s.store.ListAudit(100)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(w, entries)
}

func (s *AdminServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	type UplinkStatus struct {
		Name     string `json:"name"`
		Healthy  bool   `json:"healthy"`
		Active   int64  `json:"active"`
		Requests uint64 `json:"requests"`
		BytesIn  uint64 `json:"bytes_in"`
		BytesOut uint64 `json:"bytes_out"`
		RTTMs    int64  `json:"rtt_ms"`
		Weight   int    `json:"weight"`
		Heals    int    `json:"heals"`
		// Detail: OpenVPN uplinks report protocol, server, address, cipher
		// and the last error.
		Detail map[string]any `json:"detail,omitempty"`
	}
	type Status struct {
		Strategy string           `json:"strategy"`
		Active   int64            `json:"active"`
		Requests uint64           `json:"requests"`
		BytesIn  uint64           `json:"bytes_in"`
		BytesOut uint64           `json:"bytes_out"`
		DNSCache int              `json:"dns_cache_size"`
		Persist  *persistInfo     `json:"persist,omitempty"`
		Image    *imageVerifyInfo `json:"image,omitempty"`
		Update   *updater.State   `json:"update,omitempty"`
		OSUpdate *osUpdateBrief   `json:"os_update,omitempty"`
		Deadman  map[string]any   `json:"deadman,omitempty"`
		Paranoid *paranoid.Status `json:"paranoid,omitempty"`
		Panic    bool             `json:"panic,omitempty"`
		Uplinks  []UplinkStatus   `json:"uplinks"`
		Build    buildInfo        `json:"build"`
		// NewDevices: devices reported as new and not yet marked known.
		NewDevices int `json:"new_devices,omitempty"`
		// IPv6Routers: routers that hand out IPv6 past the tunnels.
		IPv6Routers int `json:"ipv6_routers,omitempty"`
	}

	req, in, out, active := s.global.Snapshot()
	dnsCache := 0
	if s.dnsHandler != nil {
		dnsCache = s.dnsHandler.CacheSize()
	}
	st := Status{
		Strategy: s.currentStrategy(),
		Active:   active,
		Requests: req,
		BytesIn:  in,
		BytesOut: out,
		DNSCache: dnsCache,
		Persist:  readPersist(),
		Image:    readImageVerify(),
	}
	st.Build = s.build()
	st.Panic = stack.Panicked()
	st.IPv6Routers = s.ipv6Warnings()
	if s.network != nil && s.network.Tracker() != nil {
		st.NewDevices = s.network.Tracker().NewCount()
	}
	if s.paranoid != nil {
		if ps := s.paranoid.Status(); ps.Enabled {
			st.Paranoid = &ps
		}
	}
	if s.deadman != nil {
		days := s.deadman.Days()
		st.Deadman = map[string]any{"days": days}
		if last := s.deadman.LastCheckIn(); days > 0 && !last.IsZero() {
			st.Deadman["fires_at"] = last.Add(time.Duration(days) * 24 * time.Hour).UTC().Format(time.RFC3339)
		}
	}
	if s.updater != nil {
		if us := s.updater.State(); us.Available || us.Installed != "" || us.Busy != "" {
			st.Update = &us
		}
	}
	st.OSUpdate = s.osUpdateBrief()
	for _, u := range s.liveUplinks() {
		ur, ui, uo, ua := u.Metrics().Snapshot()
		heals := 0
		if h, ok := u.(interface{ Heals() int }); ok {
			heals = h.Heals()
		}
		var detail map[string]any
		if d, ok := u.(interface{ Status() map[string]any }); ok {
			detail = d.Status()
		}
		if detail != nil && detail["type"] == "client" && s.geo != nil {
			// provider client: show where its traffic leaves (cached lookup)
			var dial geo.DialFunc
			if u.Healthy() {
				dial = u.DialContext
			}
			if info, _ := s.geo.Get("uplink:"+u.Name(), dial); info != nil {
				detail["exit"] = info
			}
		}
		st.Uplinks = append(st.Uplinks, UplinkStatus{
			Detail:   detail,
			Heals:    heals,
			Name:     u.Name(),
			Healthy:  u.Healthy(),
			Active:   ua,
			Requests: ur,
			BytesIn:  ui,
			BytesOut: uo,
			RTTMs:    u.RTT().Milliseconds(),
			Weight:   u.Weight(),
		})
	}
	jsonOK(w, st)
}

func (s *AdminServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	ups := s.liveUplinks()
	healthy := 0
	for _, u := range ups {
		if u.Healthy() {
			healthy++
		}
	}
	status := "ok"
	code := http.StatusOK
	if healthy == 0 && len(ups) > 0 {
		status = "degraded"
		code = http.StatusServiceUnavailable
	}
	if stack.Panicked() {
		status, code = "panic", http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status": status, "healthy_count": healthy, "total_count": len(ups),
	})
}

func (s *AdminServer) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var uplinkInfos []metrics.UplinkInfo
	for _, u := range s.liveUplinks() {
		uplinkInfos = append(uplinkInfos, metrics.UplinkInfo{
			Name: u.Name(), Healthy: u.Healthy(), Active: u.Active(),
			RTT: u.RTT(), Weight: u.Weight(), Counter: u.Metrics(),
		})
	}
	dnsCache := 0
	if s.dnsHandler != nil {
		dnsCache = s.dnsHandler.CacheSize()
	}
	metrics.WritePrometheus(w, s.global, uplinkInfos, dnsCache)
}

func (s *AdminServer) notifyChange() {
	if s.OnConfigChange != nil {
		s.OnConfigChange()
	}
}

// --- Helpers ---

func (s *AdminServer) liveUplinks() []uplink.Uplink {
	if s.uplinks == nil {
		return nil
	}
	return s.uplinks.Snapshot()
}

func (s *AdminServer) handleVaultExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	snap, err := s.store.ExportSnapshot()
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	raw, err := store.SnapshotJSON(snap)
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sealed, err := mpvcrypto.SealVault(raw, req.Password)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.confirmPassword(w, r) {
		return
	}
	_ = s.store.LogAudit("backup", "vault", "", "exported")
	jsonOK(w, map[string]string{"vault": sealed})
}

func (s *AdminServer) handleVaultImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Password string `json:"password"`
		Vault    string `json:"vault"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	raw, err := mpvcrypto.OpenVault(req.Vault, req.Password)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	snap, err := store.ParseSnapshot(raw)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.confirmPassword(w, r) {
		return
	}
	if err := s.importSnapshot(snap); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.store.LogAudit("restore", "vault", "", "imported")
	s.notifyChange()
	jsonOK(w, map[string]string{"status": "imported"})
}

func jsonOK(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	// An empty list must be [] for the UI, never null (the rules page did not
	// render at all with zero rules, so the first rule could not be added).
	if v := reflect.ValueOf(data); v.Kind() == reflect.Slice && v.IsNil() {
		data = []struct{}{}
	}
	_ = json.NewEncoder(w).Encode(data)
}

func (s *AdminServer) currentStrategy() string {
	if s.strategyName != nil {
		if n := s.strategyName(); n != "" {
			return n
		}
	}
	return s.strategy
}

// securityHeaders: the admin UI is never framed (clickjacking), MIME types are
// not sniffed, and scripts/styles may only come from the page itself.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store") // keys, tokens, addresses
		}
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

// hsts only for a name with a Let's Encrypt certificate: with the self-signed
// one a browser that knows HSTS could not open the page at all any more.
func (s *AdminServer) hsts(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && s.certs.For(certs.UseAdmin, r.TLS.ServerName) != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=2592000")
		}
		next.ServeHTTP(w, r)
	})
}

// validName: uplink and list names show up in the UI, logs and rules.
var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func checkName(n string) error {
	if !validName.MatchString(n) {
		return fmt.Errorf("name %q: 1-64 characters of A-Z a-z 0-9 . _ - (starting with a letter or digit)", n)
	}
	return nil
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// checkUplinkRow rejects what would only fail later when the tunnel is built,
// so the admin form can show the reason right away.
// typeLabel names an uplink type for messages.
func typeLabel(t string) string {
	switch t {
	case "openvpn":
		return "OpenVPN"
	case "ipsec":
		return "IPsec/IKEv2"
	case "amneziawg":
		return "AmneziaWG"
	case "socks5":
		return "SOCKS5"
	case "tailscale":
		return "Tailscale"
	case "client":
		return "Provider client"
	}
	return "WireGuard"
}

func checkUplinkRow(u *store.UplinkRow) error {
	u.Conf = wgquick.Repair(u.Conf)
	if strings.TrimSpace(u.Name) == "" || strings.TrimSpace(u.Conf) == "" {
		return fmt.Errorf("name and conf are required")
	}
	if err := checkName(u.Name); err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(u.Name), config.DirectUplink) {
		return fmt.Errorf("the name %q is reserved for traffic past the VPN", config.DirectUplink)
	}
	if u.Weight < 0 || u.Weight > 1000 {
		return fmt.Errorf("weight must be between 1 and 1000")
	}
	if u.MTU != 0 && (u.MTU < 576 || u.MTU > 9000) {
		return fmt.Errorf("mtu must be 0 (automatic) or between 576 and 9000")
	}
	if ikev2conf.IsProfile(u.Conf) {
		// IPsec/IKEv2: the server assigns the tunnel address
		if _, err := ikev2conf.Parse(u.Conf); err != nil {
			return fmt.Errorf("IKEv2 profile: %w", err)
		}
		u.LocalIP = ""
		return nil
	}
	if uplink.IsClient(u.Conf) {
		// provider's own client (docs/fremd-client.md): no address of its own
		if _, err := fremd.Parse(u.Conf); err != nil {
			return err
		}
		u.LocalIP = ""
		return nil
	}
	if uplink.IsTailscale(u.Conf) {
		// Tailscale/Headscale: the tailnet assigns the address
		if _, err := tailnet.ParseUplink(u.Conf); err != nil {
			return err
		}
		u.LocalIP = ""
		return nil
	}
	if uplink.IsProxy(u.Conf) {
		// SOCKS5 proxy: no tunnel address of its own
		c, err := uplink.ParseProxy(u.Conf)
		if err != nil {
			return err
		}
		if strings.EqualFold(c.Via, u.Name) {
			return fmt.Errorf("SOCKS5 uplink: Via must be another uplink")
		}
		u.LocalIP = ""
		return nil
	}
	if openvpn.IsProfile(u.Conf) {
		// OpenVPN: the server assigns the tunnel address
		if _, err := openvpn.Parse(u.Conf); err != nil {
			return fmt.Errorf("OpenVPN profile: %w", err)
		}
		u.LocalIP = ""
		return nil
	}
	if wgquick.Is(u.Conf) {
		if rep := wgquick.Check(u.Conf); !rep.OK {
			for _, is := range rep.Issues {
				// a missing IPv4 Address is fine with a local_ip (checked below)
				if is.Level == wgquick.LevelError && !(strings.HasPrefix(is.EN, "Address") && strings.TrimSpace(u.LocalIP) != "") {
					if is.HintEN != "" {
						return fmt.Errorf("wg-quick: %s – %s", is.EN, is.HintEN)
					}
					return fmt.Errorf("wg-quick: %s", is.EN)
				}
			}
		}
		f, err := wgquick.Parse(u.Conf)
		if err != nil {
			return err
		}
		if len(f.AWG) > 0 {
			if err := checkAWG(f.AWG); err != nil {
				return err
			}
		}
		if _, err := transport.Parse(u.Conf); err != nil {
			return err
		}
	}
	if _, err := netip.ParseAddr(strings.TrimSpace(u.LocalIP)); err != nil {
		return fmt.Errorf("local_ip missing or invalid (a wg-quick file with an IPv4 Address fills it in)")
	}
	return nil
}

// fillLocalIP takes local_ip from a pasted wg-quick file (its Address) when the
// form left it empty.
func fillLocalIP(u *store.UplinkRow) {
	if strings.TrimSpace(u.LocalIP) != "" {
		return
	}
	if ip, ok := wgquick.LocalIP(u.Conf); ok {
		u.LocalIP = ip.String()
	}
}

// newSetupPIN returns 8 characters without look-alikes (0/O, 1/I/L).
func newSetupPIN() string {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

// build describes the running binary for the admin UI.
func (s *AdminServer) build() buildInfo {
	return buildInfo{Version: s.version, Commit: s.commit, Built: s.buildTime}
}

// buildInfo is shown in the admin UI (bottom right) and links to the release.
type buildInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
	Built   string `json:"built,omitempty"`
}
