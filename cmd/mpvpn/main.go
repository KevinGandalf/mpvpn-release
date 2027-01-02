package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/auth"
	"github.com/KevinGandalf/mpvpn-Full/internal/balancer"
	"github.com/KevinGandalf/mpvpn-Full/internal/brand"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/control"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
	"github.com/KevinGandalf/mpvpn-Full/internal/dns"
	"github.com/KevinGandalf/mpvpn-Full/internal/fremd"
	"github.com/KevinGandalf/mpvpn-Full/internal/geo"
	"github.com/KevinGandalf/mpvpn-Full/internal/hostcfg"
	"github.com/KevinGandalf/mpvpn-Full/internal/limiter"
	"github.com/KevinGandalf/mpvpn-Full/internal/logging"
	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
	"github.com/KevinGandalf/mpvpn-Full/internal/mgmtwg"
	"github.com/KevinGandalf/mpvpn-Full/internal/presets"
	"github.com/KevinGandalf/mpvpn-Full/internal/providers"
	"github.com/KevinGandalf/mpvpn-Full/internal/rotation"
	"github.com/KevinGandalf/mpvpn-Full/internal/rules"
	"github.com/KevinGandalf/mpvpn-Full/internal/setup"
	"github.com/KevinGandalf/mpvpn-Full/internal/sinkhole"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/statedir"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/update"
	"github.com/KevinGandalf/mpvpn-Full/internal/updater"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
	"github.com/KevinGandalf/mpvpn-Full/internal/vlan"
	"github.com/KevinGandalf/mpvpn-Full/internal/web"
)

// liveMu serialises live reconfiguration (admin changes, SIGHUP reload).
var liveMu sync.Mutex

var (
	version   = "dev"
	buildTime = "unknown"
	commit    = "" // -ldflags -X main.commit=<short hash>
)

func main() {
	fremd.MaybeWrap() // started as the wrapper of a provider's client: never returns
	cfgPath := flag.String("config", "config.yaml", "path to config file or .vault")
	showVersion := flag.Bool("version", false, "show version and exit")
	doInstall := flag.Bool("install", false, "install this binary as a service on this box (packages, OpenRC/systemd, IPv6 off) and exit; needs root")
	verifyBin := flag.String("verify-update", "", "path of a downloaded binary to verify")
	verifySig := flag.String("verify-sig", "", "path of the Ed25519 signature (base64)")
	vaultExport := flag.String("vault-export", "", "write encrypted config vault to this path (e.g. /dev/shm/mpvpn.vault)")
	vaultImport := flag.String("vault-import", "", "import encrypted config vault from this path")
	vaultPass := flag.String("vault-password", "", "vault password (or env MPVPN_VAULT_PASSWORD); visible in the process list")
	vaultPassFile := flag.String("vault-password-file", "", "file with the vault password")
	doSetup := flag.Bool("setup", false, "force first-time setup wizard (default: auto if no config yet)")
	setupAddr := flag.String("setup-addr", "", "setup listen address (default: current IPv4:9090)")
	reconfigure := flag.Bool("reconfigure", false, "allow setup even if already completed")
	encryptCfg := flag.String("encrypt-config", "", "encrypt a plaintext YAML file into -config (.vault)")
	dbSnapshot := flag.String("db-snapshot", "", "write a consistent copy of the admin database to this path and exit (for mpvpn-vault-sync)")
	dbPath := flag.String("db-path", "", "admin database path for -db-snapshot (default: from the config)")
	resetPW := flag.Bool("reset-admin-password", false, "set a new admin UI password on the console (asked twice) and sign every session out")
	reset2FA := flag.Bool("reset-2fa", false, "remove the admin UI two-factor sign-in (TOTP and all security keys)")
	mgmtAdd := flag.String("mgmt-add", "", "management WireGuard: add an admin device and print its WireGuard file")
	mgmtRemove := flag.String("mgmt-remove", "", "management WireGuard: remove an admin device")
	mgmtList := flag.Bool("mgmt-list", false, "management WireGuard: show the tunnel and its devices")
	tsKey := flag.String("tailscale-key", "", "Tailscale/Headscale exit node: store its pre-auth key encrypted (KEY, - reads it from stdin, none removes it) – docs/tailscale.md")
	clientRun := flag.String("client-run", "", "client uplink: run a command in the namespace of the running provider client of uplink NAME, e.g. -client-run adguard-de -- adguardvpn-cli login (docs/fremd-client.md)")
	tsStatus := flag.Bool("tailscale-status", false, "Tailscale/Headscale: status of the exit node and the Tailscale uplinks")
	tgAdd := flag.String("tg-add", "", "Telegram proxy from outside: add an access for a person and print its tg:// link")
	tgDays := flag.Int("tg-days", 0, "with -tg-add: days until the access ends (0 = no end)")
	tgRemove := flag.String("tg-remove", "", "Telegram proxy from outside: remove an access")
	tgList := flag.Bool("tg-list", false, "Telegram proxy: show settings and accesses")
	rwAdd := flag.String("rw-add", "", "road-warrior access: add a device (phone, laptop) and print its WireGuard file")
	rwRemove := flag.String("rw-remove", "", "road-warrior access: remove a device")
	rwList := flag.Bool("rw-list", false, "road-warrior access: show the server and its devices")
	rwLink := flag.String("rw-link", "", "road-warrior access: new HTTP/3 password for a device, print its hysteria2:// link")
	certList := flag.Bool("cert-list", false, "certificates: show the Let's Encrypt certificates and their status")
	certAdd := flag.String("cert-add", "", "certificates: order one, e.g. 'domains=box.example.org dns=desec use=admin' (API token on stdin, docs/zertifikate.md)")
	certRenew := flag.String("cert-renew", "", "certificates: renew the certificate ID now")
	certRemove := flag.String("cert-remove", "", "certificates: remove the certificate ID")
	updWatch := flag.String("update-watch", "", "internal: rollback watchdog after a binary update (run from the previous binary)")
	ipsecAdd := flag.String("ipsec-add", "", "IPsec/IKEv2: add or replace the uplink NAME from an [IKEv2] profile on stdin (docs/ipsec-ikev2.md)")
	provLocations := flag.String("provider-locations", "", "provider assistant: list countries and cities (nordvpn, pia, mullvad, ivpn, azirevpn, surfshark) – docs/anbieter-assistent.md")
	provServers := flag.String("provider-servers", "", "provider assistant: list servers, PROVIDER/COUNTRY[/CITY-ID] (e.g. nordvpn/DE)")
	provAdd := flag.String("provider-add", "", "provider assistant: create uplinks, PROVIDER/COUNTRY[/CITY-ID]; login as key=value lines on stdin (token= or username=, password=)")
	provCount := flag.Int("provider-count", 1, "with -provider-add: number of servers (best first)")
	provPick := flag.String("provider-pick", "", "with -provider-add: these servers (comma-separated hosts) instead of the best")
	provProto := flag.String("provider-proto", "", "with -provider-servers/-provider-add: wireguard (default), openvpn_udp, openvpn_tcp or ipsec – what the provider offers")
	provRefresh := flag.String("provider-refresh", "", "provider assistant: renew the uplink now (log in again, register the key again)")
	devUplink := flag.String("device-uplink", "", "send everything of one device through one uplink: IP=UPLINK (IP= removes it, list shows them) – a rule with only src_ip, like the Netzwerk page (docs/vlan.md)")
	devKnown := flag.String("device-known", "", "new-device notification: mark devices as known, MAC[,MAC…] (list shows them) – docs/vlan.md")
	clientsScan := flag.Bool("clients", false, "list the devices of the LAN and the VLANs now (scan, names, vendor) – the shell side of the Netzwerk page (docs/vlan.md)")
	ipv6Check := flag.Bool("ipv6-check", false, "ask the routers in the LAN and the VLANs whether they hand out IPv6, which devices would use past MPVPN, and exit (docs/leak-schutz.md)")
	sinkCheck := flag.String("sinkhole-check", "", "DNS blocker: would NAME be blocked, and by which list? For one device: NAME@IP (docs/dns-sinkhole.md)")
	sinkStatus := flag.Bool("sinkhole-status", false, "DNS blocker: show the lists in use with their size and age")
	ipsecCA := flag.String("ipsec-ca", "", "with -ipsec-add: the provider's CA certificate file (PEM or DER, e.g. comodo.crt)")
	rotServers := flag.String("rotation-servers", "", "rotation: alternative servers of the WireGuard uplink NAME – shows them, or sets them from stdin (PUBLICKEY, host:port per line; empty input removes them)")
	rotateCmd := flag.Bool("rotate", false, "rotation: tell the running MPVPN to switch to the next VPN connections now and exit")
	panicCmd := flag.Bool("panic", false, "emergency: tell the running MPVPN to cut all traffic now (like the panic button) and exit")
	dmCheckin := flag.Bool("deadman-checkin", false, "check in for the dead-man switch (reset its timer) and exit")
	var setFlags multiFlag
	flag.Var(&setFlags, "set", "change an admin setting from the shell, KEY=VALUE (repeatable; e.g. -set deadman_days=7 -set paranoid=yes); the running service applies it at once")
	getFlag := flag.Bool("get", false, "print all admin settings (KEY=VALUE) and exit")
	pmNewKey := flag.Bool("paranoid-new-key", false, "paranoid mode: generate a new knock key, store it, print it and exit")
	knock := flag.String("knock", "", "paranoid mode: send one heartbeat to the box, e.g. imaps://box.example:993 (imap, imaps, smtp, submission, dns) and exit")
	knockKey := flag.String("knock-key", "", "knock key (base64; or MPVPN_KNOCK_KEY / -knock-key-file)")
	knockKeyFile := flag.String("knock-key-file", "", "file with the knock key")
	updCheck := flag.Bool("update-check", false, "ask the update server for a new version, print it with its changelog and exit")
	updApply := flag.Bool("update-apply", false, "download, verify and install the new version (binary: replace + restart the service; RAM-disk: write the image to the boot medium) and exit")
	osCheck := flag.Bool("os-update-check", false, "operating system: load the package lists, show the waiting updates and exit (docs/os-updates.md)")
	osApply := flag.Bool("os-update-apply", false, "operating system: install the waiting package updates now and exit (never reboots)")
	osPlan := flag.String("os-update-plan", "", "operating system: install the updates once at a planned time, \"YYYY-MM-DD HH:MM\" in local time (off removes the plan, show prints it)")
	osJob := flag.String("os-update-job", "", "internal: the update process started by the service")
	fpBoot := flag.Bool("fingerprint-boot", false, "apply the WAN fingerprint settings that must precede DHCP (random MAC, DHCP identity) and exit – run before networking (OpenRC mpvpn-fingerprint)")
	flag.Parse()

	if *showVersion {
		brand.Print()
		if commit != "" {
			fmt.Printf("mpvpn-pro %s (%s, %s)\n", version, commit, buildTime)
		} else {
			fmt.Printf("mpvpn-pro %s (%s)\n", version, buildTime)
		}
		os.Exit(0)
	}
	if *doInstall {
		os.Exit(runInstall())
	}

	if *mgmtAdd != "" || *mgmtRemove != "" || *mgmtList {
		os.Exit(runMgmtCLI(*cfgPath, *mgmtAdd, *mgmtRemove, *mgmtList))
	}
	if *ipv6Check {
		os.Exit(runIPv6Check(*cfgPath))
	}
	if *clientRun != "" {
		os.Exit(runClientCLI(*clientRun, flag.Args()))
	}
	if *tsKey != "" || *tsStatus {
		os.Exit(runTailscaleCLI(*cfgPath, *tsKey, *tsStatus))
	}
	if *tgAdd != "" || *tgRemove != "" || *tgList {
		os.Exit(runTelegramCLI(*cfgPath, *tgAdd, *tgRemove, *tgDays))
	}
	if *rwAdd != "" || *rwRemove != "" || *rwLink != "" || *rwList {
		os.Exit(runRWCLI(*cfgPath, *rwAdd, *rwRemove, *rwLink, *rwList))
	}
	if *certList || *certAdd != "" || *certRenew != "" || *certRemove != "" {
		os.Exit(runCertCLI(*cfgPath, *certAdd, *certRenew, *certRemove))
	}
	if *osJob != "" {
		os.Exit(runOSUpdateJob(*osJob))
	}
	if *osPlan != "" {
		os.Exit(runOSUpdatePlan(*osPlan))
	}
	if *osCheck || *osApply {
		os.Exit(runOSUpdateCLI(*cfgPath, *osApply))
	}
	if *updWatch != "" {
		os.Exit(runUpdateWatch(*updWatch))
	}
	switch {
	case *provLocations != "":
		os.Exit(runProviderLocations(*cfgPath, *provLocations))
	case *provServers != "":
		os.Exit(runProviderServers(*cfgPath, *provServers, *provProto))
	case *provAdd != "":
		os.Exit(runProviderAdd(*cfgPath, *provAdd, *provCount, *provPick, *provProto))
	case *provRefresh != "":
		os.Exit(runProviderRefresh(*cfgPath, *provRefresh))
	}
	if *sinkCheck != "" || *sinkStatus {
		os.Exit(runSinkholeCLI(*cfgPath, *sinkCheck))
	}
	if *clientsScan {
		os.Exit(runClientsCLI(*cfgPath))
	}
	if *devKnown != "" {
		os.Exit(runDeviceKnownCLI(*cfgPath, *devKnown))
	}
	if *devUplink != "" {
		os.Exit(runDeviceUplinkCLI(*cfgPath, *devUplink))
	}
	if *ipsecAdd != "" {
		os.Exit(runIPsecAddCLI(*cfgPath, *ipsecAdd, *ipsecCA))
	}
	if *rotServers != "" {
		os.Exit(runRotationServersCLI(*cfgPath, *rotServers))
	}
	if *rotateCmd {
		os.Exit(runRotateCLI())
	}
	if *panicCmd {
		os.Exit(runPanicCLI())
	}
	if *dmCheckin {
		os.Exit(runDeadmanCheckin())
	}
	if len(setFlags) > 0 || *getFlag || *pmNewKey {
		os.Exit(runSettingsCLI(*cfgPath, setFlags, *getFlag, *pmNewKey))
	}
	if *knock != "" {
		os.Exit(runKnock(*knock, *knockKey, *knockKeyFile))
	}
	if *updCheck || *updApply {
		os.Exit(runUpdateCLI(*cfgPath, *updApply))
	}

	if *verifyBin != "" {
		if *verifySig == "" {
			*verifySig = *verifyBin + ".sig"
		}
		if err := update.VerifyFiles(*verifyBin, *verifySig); err != nil {
			slog.Error("verify-update failed", "error", err)
			os.Exit(1)
		}
		fmt.Println("ok")
		os.Exit(0)
	}

	if *dbSnapshot != "" {
		src := *dbPath
		if src == "" {
			if cfg, err := config.LoadWithPassword(*cfgPath, config.PasswordFromEnv(*cfgPath)); err == nil && cfg.Admin.DBPath != "" {
				src = cfg.Admin.DBPath
			} else {
				src = "/var/lib/mpvpn/mpvpn.db"
			}
		}
		if err := store.SnapshotTo(src, *dbSnapshot); err != nil {
			slog.Error("db-snapshot failed", "error", err)
			os.Exit(1)
		}
		fmt.Println("wrote", *dbSnapshot)
		os.Exit(0)
	}

	if *resetPW || *reset2FA {
		p := adminDBPath(*cfgPath, *dbPath)
		if *resetPW {
			if err := resetAdminPassword(p); err != nil {
				fmt.Fprintln(os.Stderr, "mpvpn-pro: reset-admin-password:", err)
				os.Exit(1)
			}
			fmt.Println("Admin password changed; all sessions signed out.")
		}
		if *reset2FA {
			if err := resetTwoFactor(p); err != nil {
				fmt.Fprintln(os.Stderr, "mpvpn-pro: reset-2fa:", err)
				os.Exit(1)
			}
			fmt.Println("Two-factor sign-in removed (TOTP and security keys).")
		}
		os.Exit(0)
	}

	pass := *vaultPass
	if *vaultPassFile != "" {
		b, err := os.ReadFile(*vaultPassFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mpvpn-pro: -vault-password-file:", err)
			os.Exit(1)
		}
		pass = strings.TrimRight(string(b), "\r\n")
	}
	if pass == "" {
		pass = config.PasswordFromEnv(*cfgPath)
	}

	if *encryptCfg != "" {
		dst := config.VaultPath(*cfgPath)
		if err := config.EncryptFile(*encryptCfg, dst, pass); err != nil {
			slog.Error("encrypt-config", "error", err)
			os.Exit(1)
		}
		fmt.Println("wrote", dst)
		os.Exit(0)
	}

	if *fpBoot {
		// Before networking: never start the setup wizard, never block the boot.
		if c, err := config.LoadWithPassword(*cfgPath, pass); err == nil {
			logging.Setup(c.Logging.Level, c.Logging.Format)
			fingerprintBoot(c.Fingerprint)
		} else if !os.IsNotExist(err) {
			slog.Warn("fingerprint (boot): config not readable – skipped", "error", err)
		}
		os.Exit(0)
	}

	if *doSetup || setup.NeedFirstRun(*cfgPath) {
		if err := setup.Run(setup.Options{Addr: *setupAddr, OutPath: *cfgPath, Reconfigure: *reconfigure,
			AdminListen: os.Getenv("MPVPN_SETUP_ADMIN_LISTEN"), DNSLocal: os.Getenv("MPVPN_SETUP_DNS_LOCAL")}); err != nil {
			slog.Error("setup", "error", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	// Programs started later (tailscaled, package manager, scripts) inherit
	// the environment: they must not see the vault password.
	_ = os.Unsetenv("MPVPN_VAULT_PASSWORD")
	if *vaultPass != "" {
		slog.Warn("-vault-password is visible in the process list – use vault.env, MPVPN_VAULT_PASSWORD or -vault-password-file")
	}

	cfg, err := config.LoadWithPassword(*cfgPath, pass)
	if err != nil {
		if os.IsNotExist(err) {
			slog.Error("no config found – run first-time setup", "hint", "mpvpn-pro -setup -config "+*cfgPath)
		} else {
			slog.Error("config load failed", "error", err)
		}
		os.Exit(1)
	}

	if *vaultExport != "" || *vaultImport != "" {
		if err := runVault(cfg, *vaultExport, *vaultImport, pass); err != nil {
			slog.Error("vault", "error", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	logRing := logging.SetupWithRing(cfg.Logging.Level, cfg.Logging.Format, cfg.Logging.RingSize)
	applyMemoryLimit()
	// Spuren & Speicher: disable core dumps and lock memory so key material
	// (uplink keys, admin DB master key) cannot be swapped out. Runs before
	// any secrets/keys are loaded. Best effort; a failed mlock only warns.
	hardenProcess()
	brand.Print()
	slog.Info("MPVPN starting",
		"version", version,
		"config", *cfgPath,
		"strategy", cfg.Strategy)

	// A freshly installed binary that keeps failing to start is rolled back
	// (updater.CheckPending); exit so the supervisor starts the old one.
	selfExe := ""
	if p, err := os.Executable(); err == nil {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			selfExe = r
		}
	}
	if selfExe != "" && updater.CheckPending(selfExe, version) {
		os.Exit(1)
	}

	// With the admin panel on, open its database first: settings changed in the
	// UI (strategy, TUN, DNS, health) override the config file and have to be
	// in place before the uplinks, the TUN and the DNS listener start.
	fileCfg := *cfg // config file values; stored settings are applied on top
	var db *store.Store
	if cfg.Admin.Enabled {
		var dbErr error
		if cfg.Admin.Ramdisk {
			db, dbErr = store.OpenRamdisk(cfg.Admin.DBPath)
		} else {
			db, dbErr = store.Open(cfg.Admin.DBPath)
		}
		if dbErr != nil {
			slog.Error("admin db open failed", "error", dbErr)
			os.Exit(1)
		}
		defer db.Close()
		masterKey, err := mpvcrypto.LoadOrCreateMasterKey(cfg.Admin.MasterKey)
		if err != nil {
			slog.Error("master key failed", "error", err)
			db.Close()
			os.Exit(1)
		}
		db.SetMasterKey(masterKey)
		applyStoredSettings(db, cfg)
	}

	globalMetrics := &metrics.Counter{}
	initTailscale(cfg) // state dir of the Tailscale uplinks, firewall marks
	initClients()      // client uplinks: host firewall for their namespaces
	upSet := uplink.NewSet(nil)
	uplink.Lookup = upSet.Get // SOCKS5 uplinks reach their proxy through another uplink (Via)
	picker := balancer.NewPicker(cfg.Strategy, balancer.NewStrategy(cfg.Strategy))

	var names []string
	uplinksPending := false
	uplinkRetry := make(chan struct{}, 1)
	// a client installed from the admin UI: start the uplinks waiting for it
	fremd.OnInstalled = func(string) {
		select {
		case uplinkRetry <- struct{}{}:
		default:
		}
	}
	if cfg.TUN.CaptureDefault {
		// After a restart or crash the capture rules and kill switch of the
		// previous run are still active. Replies to the (fwmarked) endpoint
		// DNS lookups and WireGuard handshakes must pass rp_filter before the
		// tunnel exists, so the reply-mark rules go in before any uplink.
		stack.PrepareCapture()
	}
	uplink.AutoPQ.Store(cfg.PQAutoOn())
	for _, u := range cfg.Uplinks {
		mtu := u.MTU
		if mtu == 0 {
			mtu = cfg.TUN.MTU
		}
		names = append(names, u.Name)
		wg, err := uplink.New(u.Name, u.Conf, u.LocalIP, mtu, u.Weight, u.PQ)
		if err != nil {
			// One unreachable provider (DNS hiccup at boot, typo in one conf)
			// must not take the others down: start without it and retry in
			// the background. Exiting here crash-looped the whole service.
			slog.Error("uplink init failed – starting without it, retrying in the background", "uplink", u.Name, "error", err)
			uplinksPending = true
			continue
		}
		uplink.StartHealthWithCallback(wg, cfg.Health.Probe, cfg.Health.Interval, cfg.Health.Timeout, cfg.Health.FailThreshold, logHealthEvent)
		upSet.Replace(append(upSet.Snapshot(), wg))
		slog.Info("uplink ready", "name", u.Name, "weight", u.Weight, "local_ip", u.LocalIP)
	}

	connLimiter := limiter.New(cfg.Limits.MaxConnsGlobal, cfg.Limits.MaxConnsPerUplink, names)
	ctrl := control.New(upSet, connLimiter, cfg.Health, cfg.TUN.MTU)
	ctrl.OnHealth = logHealthEvent
	ctrl.RememberYAML(cfg.Uplinks)

	templates := &presets.Remote{
		URL:       cfg.Templates.URL,
		Interval:  cfg.Templates.Interval,
		CachePath: filepath.Join(filepath.Dir(cfg.Admin.DBPath), "split-dns-templates.json"),
		OnChange: func() {
			slog.Info("split dns: lists re-resolved with new templates", "version", presets.Current().Version)
		},
	}
	templates.LoadCache()
	adminTemplates := templates
	if cfg.Templates.Disabled {
		adminTemplates = nil
	} else {
		// The first fetch waits until the tunnels are up: it goes out
		// through them like any other traffic of this host.
		go templates.Run(context.Background(), 20*time.Second)
	}

	ruleEngine := rules.New(cfg.Rules)
	ruleEngine.ReloadLists(cfg.Lists)
	dnsCfg := cfg.DNS
	dnsCfg.Local = cfg.DNS.ListenAddr(cfg.TUN.CaptureDefault)
	dnsHandler := dns.New(dnsCfg, ruleEngine, upSet, picker)
	dnsHandler.SetBlockDoH(!cfg.DNS.AllowDoH)
	// Privacy / No-Log: no_log forces the Top-Domains statistics off and
	// suppresses per-query log lines. Works purely from the config (no Pro
	// needed); the admin UI toggle is the only Pro-gated part.
	dnsHandler.SetNoLog(cfg.Logging.NoLog)
	dnsHandler.SetTopEnabled(cfg.DNS.TopDomainsOn(cfg.Logging.NoLog))
	// DNS blocker (docs/dns-sinkhole.md): its lists come through the uplinks.
	sink := sinkhole.New(sinkholeDir(cfg), uplinkDialer(upSet))
	sink.Configure(cfg.DNS.Sinkhole)
	sink.SetStats(cfg.DNS.TopDomainsOn(cfg.Logging.NoLog), cfg.Clients.LogOn(cfg.Logging.NoLog))
	dnsHandler.SetSinkhole(sink)
	go sink.Run(context.Background(), 20*time.Second)
	var dhcpMgr *dhcp.Manager
	var hostMu sync.Mutex
	hostSSH := cfg.SSH
	var geoLocator *geo.Locator
	if !cfg.Geo.Disabled {
		geoLocator = geo.New()
		geoLocator.URL = cfg.Geo.URL
	}
	// "direct": the WAN past the tunnels, only for rules/lists that name it.
	direct := uplink.NewDirect(cfg.DNS.DirectServers)
	dnsHandler.SetDirect(direct)

	// Host services answer only local networks; set before the firewall
	// is loaded by NewIngress, updated live when ports change.
	setGuard(cfg, dnsCfg.Local)

	ing, err := newIngressRetry(stack.IngressConfig{
		Name:           cfg.TUN.Name,
		MTU:            cfg.TUN.MTU,
		Local:          cfg.TUN.Address,
		Bal:            picker,
		Rules:          ruleEngine,
		Ups:            upSet,
		DNSHandler:     dnsHandler,
		Global:         globalMetrics,
		Limiter:        connLimiter,
		TCPIdleTimeout: cfg.Limits.TCPIdleTimeout,
		UDPIdleTimeout: cfg.Limits.UDPIdleTimeout,
		SkipHost:       cfg.TUN.SkipHostConfig,
		CaptureDefault: cfg.TUN.CaptureDefault,
		KillSwitch:     cfg.TUN.KillSwitchOn(),
		StateDir:       statedir.Dir(),
		Direct:         direct,
	})
	if err != nil {
		slog.Error("ingress init failed", "error", err)
		closeUplinks(upSet)
		os.Exit(1)
	}
	defer ing.Close()

	// VLANs (interfaces, routing per VLAN, DHCP per VLAN, admin access,
	// isolation) and the client discovery of the Netzwerk page.
	var leaseStore dhcp.Store
	if db != nil {
		leaseStore = db
	}
	netRT := newNetRuntime(leaseStore)
	if db != nil {
		netRT.SetDB(db)
	}
	// Web proxy: before the VLANs, whose DHCP servers announce it only when
	// it runs.
	webPx := newWebProxy(ing, dnsHandler, netRT, globalMetrics)
	vlan.Set(vlan.NewPolicy(cfg.VLANs, vlanParent))
	run := *cfg // applyProxy marks a proxy that could not start as off
	applyProxy(webPx, &run)
	defer webPx.Close()
	tgPx := newTelegramProxy(ing)
	tgPx.apply(&run, db)
	defer tgPx.Close()
	netRT.Apply(&run)
	defer netRT.Close()

	// Optional management WireGuard (admin access from outside only through
	// an own tunnel); needs the admin database.
	// Road-warrior access: own devices on the move (4G/5G) send all their
	// traffic through the box and its uplinks; same server, own interface.
	var mgmt, rw *mgmtwg.Server
	var h3 *h3Access
	if db != nil {
		certMgr = newCertManager(db, direct)
		mgmt = mgmtwg.New()
		applyMgmt(mgmt, cfg, db)
		rw = mgmtwg.NewOn(mgmtwg.RWInterface)
		h3 = &h3Access{}
		applyRemote(rw, h3, &run, db, dnsCfg.Local)
		defer h3.Close()
		defer mgmt.Close()
		defer rw.Close()
	}

	// Tailscale/Headscale exit node (docs/tailscale.md); the Tailscale
	// uplinks were started with the other uplinks.
	tsRT.Apply(cfg, db)
	defer tsRT.Close()

	// WAN fingerprint reduction (Netz-Fingerprint): random WAN MAC, neutral
	// DHCP-client identity and TTL normalisation. All off by default and all
	// IPv4-only; applied after the firewall is loaded (so the TTL reload
	// takes effect) and undone on shutdown.
	fpRestore := applyFingerprint(cfg.Fingerprint)
	defer fpRestore()

	// Notfall: dead-man switch. One setting for both surfaces (config or, on
	// the RAM-disk, its boot settings); the RAM-disk periodic script is the
	// timer there, everywhere else this process is.
	guard := newParanoid(func() {
		// action and paths as configured right now (live settings included)
		if paranoidWipe() {
			runWipe(*cfgPath, cfg, ctrl, true)
			return
		}
		if err := runPanic(cfg, ctrl); err != nil {
			slog.Error("paranoid mode: lockdown error", "error", err)
		}
	})
	guard.Configure(paranoidConfig(cfg, db))
	setParanoidAction(cfg.Emergency.Paranoid.WithDefaults().Action)
	dm := newDeadman(effectiveDeadmanDays(cfg), cfg.Admin.Ramdisk, func() {
		if err := runPanic(cfg, ctrl); err != nil {
			slog.Error("dead-man switch: lockdown error", "error", err)
		}
	})

	stopDNS, err := dnsHandler.Serve(context.Background())
	if err != nil {
		slog.Error("dns listen failed", "error", err)
		failStartup(ing, upSet, nil, err)
	}
	defer stopDNS()
	// In capture mode every UDP/TCP 53 packet is routed into the TUN and
	// answered by MPVPN, whatever resolv.conf says, so the warning would be
	// wrong there (domain rules and lists do match).
	if cfg.DNS.Local != "" && !cfg.TUN.CaptureDefault {
		if ns, ok := dns.ResolverCheck("/etc/resolv.conf", cfg.DNS.Local); !ok {
			slog.Warn("dns: system resolver does not use MPVPN – domain rules/lists will not match and DNS bypasses the tunnel",
				"dns_local", dnsCfg.Local, "resolv_conf_nameservers", ns,
				"fix", "set 'nameserver <dns.local IP>' in /etc/resolv.conf (dns.local must listen on port 53)")
		}
	}

	if cfg.ListenToken == "" && !isLoopbackListen(cfg.Listen) {
		slog.Warn("status listen_token is empty: /api/status and /metrics are public")
	}

	webServer := web.New(upSet, globalMetrics, cfg.Strategy, dnsHandler, cfg.ListenToken)
	webServer.StrategyName = picker.Name
	go func() {
		slog.Info("web-ui listening", "addr", cfg.Listen)
		if err := webServer.Start(cfg.Listen); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("web server stopped", "error", err)
		}
	}()

	var adminServer *web.AdminServer
	var rotator *rotation.Rotator
	upd := newUpdater(cfg)
	osUpd := newOSUpdater(*cfgPath, cfg, upd, db, pass)
	if cfg.Admin.Enabled {
		if err := ctrl.SeedFromYAML(db, cfg); err != nil {
			slog.Error("db seed failed", "error", err)
			failStartup(ing, upSet, db, err)
		}
		if err := ctrl.SyncUplinks(db); err != nil {
			// Keep running with the uplinks that did start: exiting here would
			// put systemd into a restart loop and lock the admin UI out, which
			// is where a broken uplink gets fixed.
			// With no uplink at all it still keeps running: the kill switch
			// keeps the host closed and the retry below brings tunnels up as
			// soon as they can be built.
			slog.Error("uplink sync failed", "error", err, "running", upSet.Len())
			uplinksPending = true
		}
		applyRulesFromDB(db, ruleEngine)

		authMgr := auth.New(db)
		if !authMgr.HasPassword() && cfg.Admin.PasswordHash != "" {
			if err := db.SetSetting("admin_password_hash", cfg.Admin.PasswordHash); err != nil {
				slog.Error("admin password seed failed", "error", err)
				failStartup(ing, upSet, db, err)
			}
			slog.Info("admin password seeded from vault")
		}
		// DHCP server (admin UI: tab DHCP); started when it was switched on
		// LAN leases without a scope; the VLANs' servers keep theirs apart
		dhcpMgr = dhcp.NewManager(dhcp.ScopedStore{Store: db})
		netRT.SetLAN(dhcpMgr)
		netRT.Start()
		dnsHandler.SetLocalNames(netRT)
		if dc, err := db.DHCPConfig(); err == nil && (dc.Enabled || dc.RangeStart != "") {
			statics, _ := db.ListStatics()
			if err := dhcpMgr.Apply(dc, statics); err != nil {
				slog.Error("dhcp: not started", "error", err)
			}
		}
		// provider assistant: API requests through the tunnels, past them
		// (WAN) when none is up – the first uplink of a new box
		providers.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 6 * time.Second}
			if c, err := d.DialContext(ctx, network, addr); err == nil {
				return c, nil
			}
			return direct.DialContext(ctx, network, addr)
		}
		provMgr := providers.NewManager(db, func() {
			if adminServer != nil && adminServer.OnConfigChange != nil {
				adminServer.OnConfigChange()
			}
		}, func(name string) (bool, bool) {
			for _, u := range upSet.Snapshot() {
				if u.Name() == name {
					return u.Healthy(), true
				}
			}
			return false, false
		})
		go provMgr.Run(context.Background())
		rotator = rotation.New(&rotationBackend{db: db, apply: func() {
			if adminServer != nil && adminServer.OnConfigChange != nil {
				adminServer.OnConfigChange()
			}
		}})
		rotator.Configure(rotationConfig(cfg.Rotation))
		rotator.Start(make(chan struct{}))
		adminServer = web.NewAdmin(web.AdminConfig{
			Store:        db,
			Auth:         authMgr,
			Uplinks:      upSet,
			Global:       globalMetrics,
			Strategy:     cfg.Strategy,
			DNSHandler:   dnsHandler,
			UseTLS:       cfg.Admin.TLS,
			CertFile:     cfg.Admin.CertFile,
			KeyFile:      cfg.Admin.KeyFile,
			Running:      cfg,
			StrategyName: picker.Name,
			Templates:    adminTemplates,
			Direct:       direct,
			Geo:          geoLocator,
			DHCP:         dhcpMgr,
			Network:      netRT,
			IPv6:         watchIPv6Routers(cfg, netRT),
			Providers:    provMgr,
			LogRing:      logRing,
			BackupDir:    filepath.Join(statedir.Dir(), "backups"),
			ConfigPath:   *cfgPath,
			Version:      version,
			BuildTime:    buildTime,
			Commit:       commit,
			Updater:      upd,
			OSUpdate:     osUpd,
			Proxy:        webPx,
			Telegram:     tgPx,
			Certs:        certMgr,
			Deadman:      dm,
			Paranoid:     guard,
			Rotation:     rotator,
			Mgmt:         mgmt,
			Tailnet:      tsRT,
			RoadWarrior:  rw,
			HTTP3:        h3Iface(h3),
			ObfsBuiltIn:  obfsBuiltIn,
			ObfsPin:      func() string { return obfsPin() },
			OnPanic: func() error {
				return runPanic(cfg, ctrl)
			},
			ApplyHost: func(next *config.Config) error {
				hostMu.Lock()
				defer hostMu.Unlock()
				if next.SSH.Managed && !sameSSH(next.SSH, hostSSH) {
					if err := hostcfg.Default.Apply(hostcfg.SSH{Port: next.SSH.Port, PasswordAuth: next.SSH.PasswordAuth, User: next.SSH.User, Keys: next.SSH.Keys}); err != nil {
						return err
					}
					hostSSH = next.SSH
					slog.Info("admin: sshd updated", "port", next.SSH.Port, "password_login", next.SSH.PasswordAuth, "keys", len(next.SSH.Keys))
				}
				if next.Admin.Listen != "" && adminServer != nil {
					if err := adminServer.Rebind(next.Admin.Listen); err != nil {
						return err
					}
				}
				_, g, _ := safeGuard(next, dnsCfg.Local)
				return stack.SetInputGuard(g)
			},
			OnChange: func() {
				liveMu.Lock()
				defer liveMu.Unlock()
				slog.Info("admin: applying live config from database")
				live := fileCfg
				applyStoredSettings(db, &live)
				certMgr.Reload()
				direct.SetDNS(live.DNS.DirectServers)
				if ctrl.SetHealth(live.Health) {
					ctrl.RestartHealth()
					slog.Info("admin: health check updated", "probe", live.Health.Probe, "interval", live.Health.Interval)
				}
				if err := ctrl.SyncUplinks(db); err != nil {
					slog.Error("admin: uplink sync failed – retrying in the background", "error", err)
					select {
					case uplinkRetry <- struct{}{}:
					default:
					}
				}
				applyRulesFromDB(db, ruleEngine)
				if live.Strategy != picker.Name() {
					picker.Swap(live.Strategy, balancer.NewStrategy(live.Strategy))
					dnsHandler.UpdateStrategy(picker)
				}
				// The listener address (dns_local) only changes on restart.
				dnsHandler.UpdateConfig(config.DNSConfig{Local: dnsCfg.Local, TunnelDNS: live.DNS.TunnelDNS})
				// Privacy / No-Log: apply the no_log and top_domains toggles
				// live (no restart needed for the counting/logging behaviour).
				dnsHandler.SetNoLog(live.Logging.NoLog)
				dnsHandler.SetTopEnabled(live.DNS.TopDomainsOn(live.Logging.NoLog))
				sink.Configure(live.DNS.Sinkhole)
				sink.SetStats(live.DNS.TopDomainsOn(live.Logging.NoLog), live.Clients.LogOn(live.Logging.NoLog))
				upd.Configure(updaterConfig(live.Updates))
				osUpd.Configure(osUpdateConfig(live.Updates.OS))
				dm.SetDays(effectiveDeadmanDays(&live))
				guard.Configure(paranoidConfig(&live, db))
				setParanoidAction(live.Emergency.Paranoid.WithDefaults().Action)
				if rotator != nil {
					rotator.Configure(rotationConfig(live.Rotation))
				}
				applyMgmt(mgmt, &live, db)
				tsRT.Apply(&live, db)
				applyProxy(webPx, &live)
				netRT.Apply(&live)
				tgPx.apply(&live, db)
				applyRemote(rw, h3, &live, db, dnsCfg.Local)
				slog.Info("admin: live-apply complete", "uplinks", upSet.Len(), "rules", ruleEngine.Count())
			},
		})
		if certMgr != nil {
			certMgr.OnChange = adminServer.OnConfigChange
			go certMgr.Run(context.Background())
		}
		if b := adminServer.Backups(); b != nil {
			go b.Run(context.Background())
		}
		go func() {
			slog.Info("admin-ui listening", "addr", cfg.Admin.Listen, "tls", cfg.Admin.TLS)
			if err := adminServer.Start(cfg.Admin.Listen); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("admin server stopped", "error", err)
			}
		}()
	}

	var obfServer io.Closer
	if cfg.Obfuscation.Enabled {
		obfServer = startObfuscation(cfg, upSet)
	}

	upd.Start(context.Background())
	go osUpd.Run(context.Background())

	// Uplinks that could not be built at start (or by a live-apply) are
	// retried with backoff until they come up.
	go retryUplinks(uplinksPending, uplinkRetry, func() error {
		if db != nil && cfg.Admin.Enabled {
			return ctrl.SyncUplinks(db)
		}
		return ctrl.StartMissing(cfg.Uplinks)
	})

	if selfExe != "" {
		go func() {
			time.Sleep(30 * time.Second) // up and still running: keep the update
			updater.ConfirmPending(selfExe, version)
		}()
	}
	slog.Info("MPVPN running",
		"tun", cfg.TUN.Name,
		"strategy", cfg.Strategy,
		"uplinks", upSet.Len(),
		"dns_local", dnsCfg.Local,
		"dns_tunnel", cfg.DNS.TunnelDNS)

	// reloadConfig re-reads rules, lists and DNS settings (SIGHUP / rc-service
	// reload). With the admin DB the database stays the source for rules and
	// settings; the file only fills in what the DB does not override.
	reloadConfig := func() {
		slog.Info("SIGHUP received – reloading rules and DNS config")
		// VLANs and client settings of the file (the admin database's
		// "vlans" setting, when set, still wins)
		if fc, err := config.LoadWithPassword(*cfgPath, pass); err == nil {
			fileCfg.VLANs, fileCfg.Clients, fileCfg.Proxy, fileCfg.Telegram = fc.VLANs, fc.Clients, fc.Proxy, fc.Telegram
			if db == nil {
				live := *cfg
				live.VLANs, live.Clients, live.Proxy, live.Telegram = fc.VLANs, fc.Clients, fc.Proxy, fc.Telegram
				applyProxy(webPx, &live)
				netRT.Apply(&live)
				tgPx.apply(&live, nil)
				setGuard(&live, dnsCfg.Local)
			}
		} else {
			slog.Error("hot-reload: config file not readable – VLANs unchanged", "error", err)
		}
		newRules, newLists, newDNS, _, err := config.LoadRulesOnly(*cfgPath, pass)
		if err != nil {
			slog.Error("hot-reload failed", "error", err)
			return
		}
		reloadNoLog, reloadClients := fileCfg.Logging.NoLog, fileCfg.Clients
		if db != nil {
			applyRulesFromDB(db, ruleEngine)
			live := fileCfg
			live.DNS = *newDNS
			applyStoredSettings(db, &live)
			newDNS = &live.DNS
			reloadNoLog, reloadClients = live.Logging.NoLog, live.Clients
			direct.SetDNS(live.DNS.DirectServers)
			applyProxy(webPx, &live)
			netRT.Apply(&live)
			tgPx.apply(&live, db)
			setGuard(&live, dnsCfg.Local)
		} else {
			ruleEngine.ReloadAll(newRules, newLists)
			direct.SetDNS(newDNS.DirectServers)
		}
		// The listener address (dns.local) only changes on restart.
		dnsHandler.UpdateConfig(config.DNSConfig{Local: dnsCfg.Local, TunnelDNS: newDNS.TunnelDNS})
		dnsHandler.UpdateRules(ruleEngine)
		// Privacy / No-Log: re-apply the toggles on reload. noLog lives in the
		// logging section, so it is taken from the effective config built
		// above (DB override on top of the file) or the file when no DB.
		dnsHandler.SetNoLog(reloadNoLog)
		dnsHandler.SetTopEnabled(newDNS.TopDomainsOn(reloadNoLog))
		sink.Configure(newDNS.Sinkhole)
		sink.SetStats(newDNS.TopDomainsOn(reloadNoLog), reloadClients.LogOn(reloadNoLog))
		slog.Info("hot-reload complete", "rules_count", ruleEngine.Count(), "dns_tunnel", newDNS.TunnelDNS)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGWINCH)

	for {
		s := <-sig
		if s == syscall.SIGUSR1 {
			dumpMemory()
			continue
		}
		if s == syscall.SIGWINCH {
			// mpvpn-pro -rotate (shell)
			if rotator != nil {
				go func() { _, _ = rotator.RotateNow("shell") }()
			} else {
				slog.Warn("rotation requested, but it needs the admin database")
			}
			continue
		}
		if s == syscall.SIGUSR2 {
			// mpvpn-pro -panic (shell): the same as the panic button
			slog.Warn("panic requested from the shell (SIGUSR2)")
			go func() {
				if err := runPanic(cfg, ctrl); err != nil {
					slog.Error("panic: lockdown error", "error", err)
				}
			}()
			continue
		}
		if s == syscall.SIGHUP {
			liveMu.Lock()
			reloadConfig()
			liveMu.Unlock()
			// settings changed from the shell (mpvpn-pro -set): full live-apply
			if adminServer != nil && adminServer.OnConfigChange != nil {
				adminServer.OnConfigChange()
			}
			continue
		}
		slog.Info("shutdown signal received", "signal", s)
		break
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := webServer.Shutdown(shutdownCtx); err != nil {
		slog.Error("web server shutdown error", "error", err)
	}
	if dhcpMgr != nil {
		dhcpMgr.Close()
	}
	if adminServer != nil {
		if err := adminServer.Shutdown(shutdownCtx); err != nil {
			slog.Error("admin server shutdown error", "error", err)
		}
	}
	if obfServer != nil {
		if err := obfServer.Close(); err != nil {
			slog.Error("obfuscation server shutdown error", "error", err)
		}
	}

	for _, u := range upSet.Snapshot() {
		if err := u.Close(); err != nil {
			slog.Error("uplink close error", "uplink", u.Name(), "error", err)
		}
	}

	slog.Info("MPVPN stopped.")
}

// applyMemoryLimit gives the Go runtime a soft memory limit below the cgroup
// limit (e.g. systemd MemoryMax), so garbage collection reclaims buffers
// before the kernel OOM-kills the process. GOMEMLIMIT, if set, wins.
func applyMemoryLimit() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	for _, p := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		v := strings.TrimSpace(string(b))
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 || n >= 1<<60 { // "max" or the v1 "unlimited" value
			continue
		}
		limit := n / 10 * 8
		debug.SetMemoryLimit(limit)
		slog.Info("memory: Go soft limit set from cgroup", "cgroup_limit_mb", n>>20, "go_limit_mb", limit>>20)
		return
	}
}

// applyStoredSettings overrides cfg with the settings saved in the admin UI.
// Invalid stored values are skipped with a warning so a bad edit cannot keep
// the service from starting.
func applyStoredSettings(db *store.Store, cfg *config.Config) {
	for _, key := range config.SettingKeys {
		val, _ := db.GetSetting(key)
		if err := config.ApplySetting(cfg, key, val); err != nil {
			slog.Warn("settings: ignoring stored value", "key", key, "value", val, "error", err)
		}
	}
	// The obfuscation relay token set in the admin UI (encrypted secret).
	if cfg.Obfuscation.Token == "" {
		if tok, _ := db.GetSecret("obfs_token"); tok != "" {
			cfg.Obfuscation.Token = tok
		}
	}
	if cfg.Obfuscation.Enabled && cfg.Obfuscation.Mode == "" {
		cfg.Obfuscation.Mode = "websocket"
	}
	// provider assistant: Mullvad API switch (setting mullvad_api), live
	providers.SetMullvadAPI(cfg.MullvadAPIOn())
}

// logHealthEvent reports uplink failover/failback; used for every uplink,
// whether started from the config file or later from the admin database.
func logHealthEvent(event uplink.HealthEvent) {
	if event.Healthy {
		slog.Info("failback: uplink recovered, new connections will use it",
			"uplink", event.Name, "rtt", event.RTT)
	} else {
		slog.Warn("failback: uplink went down, traffic redirected to healthy uplinks",
			"uplink", event.Name)
	}
}

// failStartup closes the TUN (restoring host routes and IPv6) and the uplinks.
// os.Exit would skip the defers in main and leave policy routing in place.
func failStartup(ing *stack.Ingress, ups *uplink.Set, db *store.Store, err error) {
	slog.Error("startup failed", "error", err)
	if db != nil {
		_ = db.Close()
	}
	if ing != nil {
		_ = ing.Close()
	}
	closeUplinks(ups)
	os.Exit(1)
}

func closeUplinks(ups *uplink.Set) {
	if ups == nil {
		return
	}
	for _, u := range ups.Snapshot() {
		if err := u.Close(); err != nil {
			slog.Error("uplink close error", "uplink", u.Name(), "error", err)
		}
	}
}

// runPanic is the Notfall panic action wired into the admin UI (POST /api/panic).
// It tears every uplink down so no path can carry traffic, then forces the
// host into the hard-closed kill-switch state (firewall + blackholed policy
// table) so nothing leaves. On the RAM-disk appliance it then hands off to the
// emergency script (mpvpn-panic), which wipes the RAM secrets, closes the LUKS
// mapper and powers off. The RAM-disk destructive steps are intentionally left
// to that Pro-gated shell script; this process only stops forwarding.
// runPanicOnly: kill switch closed, uplinks down – no RAM-disk script.
func runPanicOnly(cfg *config.Config, ctrl *control.Controller) error {
	slog.Warn("PANIC: tearing down all uplinks and closing the kill switch")
	stack.MarkPanicked() // first: nothing may start tunnels from now on
	if p := webProxy.Load(); p != nil {
		p.Close() // no more tunnels, cache emptied
	}
	if t := tgProxy.Load(); t != nil {
		t.Close()
	}
	ctrl.Lockdown() // waits for a running uplink sync, closes everything
	err := stack.PanicLockdown(statedir.Dir(), cfg.TUN.Name)
	if err != nil {
		slog.Error("panic: kill switch lockdown failed", "error", err)
	}
	return err
}

func runPanic(cfg *config.Config, ctrl *control.Controller) error {
	err := runPanicOnly(cfg, ctrl)
	if cfg.Admin.Ramdisk {
		// Appliance: invoke the emergency script. Best effort:
		// a missing script must not turn the kill-switch lockdown into a failure.
		if p, lerr := exec.LookPath("mpvpn-panic"); lerr == nil {
			slog.Warn("panic: invoking ramdisk emergency script", "script", p)
			if rerr := exec.Command(p, "--from-ui").Run(); rerr != nil {
				slog.Error("panic: emergency script failed", "error", rerr)
			}
		} else {
			slog.Warn("panic: mpvpn-panic not found (not a ramdisk appliance?) – kill switch closed, uplinks down")
		}
	}
	return err
}

// deadmanTimestamp is where the dead-man-switch "last seen" timestamp lives.
// The RAM-disk periodic check (ramdisk periodic/mpvpn-deadman) is the
// authoritative timer; the admin UI only touches this file to check in, and
// the ramdisk check reads the same path.
func deadmanTimestamp() string {
	return filepath.Join(statedir.Dir(), "deadman.lastseen")
}

func writeDeadmanStamp(t time.Time) error {
	p := deadmanTimestamp()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(t.Unix(), 10)+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// effectiveDeadmanDays: emergency.dead_mans_switch_days, and on the RAM-disk
// also its boot settings (kernel cmdline mpvpn.deadman_days=N, else
// DEADMAN_DAYS in /etc/conf.d/mpvpn-ramdisk); the larger value wins, so
// either place arms the switch and the admin UI shows it.
func effectiveDeadmanDays(cfg *config.Config) int {
	days := cfg.Emergency.DeadMansSwitchDays
	if cfg.Admin.Ramdisk {
		if n := ramdiskDeadmanDays(); n > days {
			days = n
		}
	}
	return days
}

func ramdiskDeadmanDays() int {
	parse := func(v string) int {
		n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(v), `"'`))
		if err != nil || n < 0 || n > 3650 {
			return 0
		}
		return n
	}
	if b, err := os.ReadFile("/proc/cmdline"); err == nil {
		for _, f := range strings.Fields(string(b)) {
			if v, ok := strings.CutPrefix(f, "mpvpn.deadman_days="); ok {
				return parse(v)
			}
		}
	}
	if b, err := os.ReadFile("/etc/conf.d/mpvpn-ramdisk"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "DEADMAN_DAYS="); ok {
				return parse(v)
			}
		}
	}
	return 0
}

// syncDeadmanDays writes the configured interval for the RAM-disk timer
// script (StateDir/deadman.days), or removes it when the switch is off.
func syncDeadmanDays(days int) {
	p := filepath.Join(statedir.Dir(), "deadman.days")
	if days <= 0 {
		_ = os.Remove(p)
		return
	}
	_ = os.WriteFile(p, []byte(strconv.Itoa(days)+"\n"), 0o600)
}

// deadmanCheckEvery is the timer granularity (a variable for tests).
var deadmanCheckEvery = 5 * time.Minute

func readDeadmanStamp() (time.Time, bool) {
	b, err := os.ReadFile(deadmanTimestamp())
	if err != nil {
		return time.Time{}, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}, false
	}
	return time.Unix(n, 0), true
}

func applyRulesFromDB(db *store.Store, engine *rules.Engine) {
	dbRules, err := db.ListRules()
	if err != nil {
		slog.Error("load rules from db", "error", err)
		return
	}
	var cfgRules []config.RuleConfig
	for _, r := range dbRules {
		if !r.Enabled {
			continue
		}
		cfgRules = append(cfgRules, config.RuleConfig{
			Match: config.MatchConfig{
				SrcIP:   r.SrcIP,
				DstIP:   r.DstIP,
				Domain:  r.Domain,
				DstPort: uint16(r.DstPort),
				Proto:   uint8(r.Proto),
			},
			Uplink: r.UplinkName,
		})
	}
	engine.Reload(cfgRules)
	if lists, err := db.AsListConfigs(); err != nil {
		slog.Error("load lists from db", "error", err)
	} else {
		engine.ReloadLists(lists)
	}
}

func runVault(cfg *config.Config, exportPath, importPath, password string) error {
	if password == "" {
		return fmt.Errorf("vault password required (-vault-password or MPVPN_VAULT_PASSWORD)")
	}
	db, err := store.Open(cfg.Admin.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()
	key, err := mpvcrypto.LoadOrCreateMasterKey(cfg.Admin.MasterKey)
	if err != nil {
		return err
	}
	db.SetMasterKey(key)
	if exportPath != "" {
		snap, err := db.ExportSnapshot()
		if err != nil {
			return err
		}
		raw, err := store.SnapshotJSON(snap)
		if err != nil {
			return err
		}
		sealed, err := mpvcrypto.SealVault(raw, password)
		if err != nil {
			return err
		}
		if err := os.WriteFile(exportPath, []byte(sealed+"\n"), 0600); err != nil {
			return err
		}
		fmt.Println("wrote", exportPath)
		return nil
	}
	data, err := os.ReadFile(importPath)
	if err != nil {
		return err
	}
	raw, err := mpvcrypto.OpenVault(strings.TrimSpace(string(data)), password)
	if err != nil {
		return err
	}
	snap, err := store.ParseSnapshot(raw)
	if err != nil {
		return err
	}
	if err := db.ImportSnapshot(snap); err != nil {
		return err
	}
	fmt.Println("imported", importPath)
	return nil
}

// retryUplinks re-runs try (start the missing uplinks) with backoff from 5 s
// to 1 min while it fails. It starts at once when pending is set, and again
// whenever kick fires (a failed live-apply).
func retryUplinks(pending bool, kick <-chan struct{}, try func() error) {
	for {
		if !pending {
			<-kick
		}
		pending = false
		delay := 5 * time.Second
		for {
			time.Sleep(delay)
			err := try()
			if err == nil {
				slog.Info("uplink retry: all configured uplinks are running")
				break
			}
			if delay *= 2; delay > time.Minute {
				delay = time.Minute
			}
			slog.Warn("uplink retry failed", "error", err, "next_in", delay)
		}
	}
}

// isLoopbackListen reports a listen address only reachable from this host.
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// inputGuard lists the ports of MPVPN's own services (admin UI, status API,
// DNS, SSH) that answer only local networks.
func inputGuard(c *config.Config, dnsLocal string) stack.InputGuard {
	port := func(addr string) int {
		_, p, err := net.SplitHostPort(addr)
		if err != nil {
			return 0
		}
		n, _ := strconv.Atoi(p)
		return n
	}
	ssh := 22
	if c.SSH.Managed && c.SSH.Port != 0 {
		ssh = c.SSH.Port
	}
	g := stack.InputGuard{BlockDoT: !c.DNS.AllowDoT, BlockDoH: !c.DNS.AllowDoH}
	g.TCP = []int{port(c.Admin.Listen), port(c.Listen), port(dnsLocal), ssh}
	g.UDP = []int{port(dnsLocal)}
	g.AdminPort = port(c.Admin.Listen)
	if mgmtLock.Load() {
		g.AdminOnly = mgmtwg.Interface
	}
	vlanGuard(&g, c)
	guardProxy(&g, c)
	guardRW(&g, c)
	guardTelegram(&g, c)
	return g
}

// fingerprintState records a MAC set at boot (mpvpn-fingerprint, before
// networking). The running MPVPN then leaves the MAC alone: changing it again
// would cost the DHCP lease, and restoring it on stop would expose the
// factory MAC on a link that already has an address.
const fingerprintState = "/run/mpvpn-fingerprint.mac"

// fingerprintBoot applies what has to happen before the first DHCP request:
// a random WAN MAC (the link is still down) and the DHCP identity files read
// by ifupdown-ng. Errors are logged only – the boot must go on.
func fingerprintBoot(f config.FingerprintConfig) {
	if f.RandomizeMAC {
		m, err := stack.NewMACRandomizer(f.Interface)
		if err == nil {
			var mac string
			if mac, err = m.Apply(); err == nil {
				_ = os.WriteFile(fingerprintState, []byte(f.Interface+" "+mac+"\n"), 0o644)
			}
		}
		if err != nil {
			slog.Error("fingerprint (boot): could not randomise the WAN MAC", "interface", f.Interface, "error", err)
		}
	} else {
		_ = os.Remove(fingerprintState)
	}
	if f.ManageDHCP() {
		if err := hostcfg.DefaultDHCP.Apply(dhcpIdentity(f)); err != nil {
			slog.Error("fingerprint (boot): could not write the DHCP-client identity", "error", err)
		}
	} else {
		hostcfg.DefaultDHCP.Remove()
	}
}

func dhcpIdentity(f config.FingerprintConfig) hostcfg.DHCPClient {
	return hostcfg.DHCPClient{
		Interface:    f.Interface,
		Hostname:     f.NeutralHostname,
		SendHostname: f.SendHostname && strings.TrimSpace(f.NeutralHostname) != "",
		ClientID:     f.DHCPClientID,
		VendorClass:  f.DHCPVendorClass,
	}
}

// macSetAtBoot reports whether mpvpn-fingerprint already gave iface the MAC
// it has now.
func macSetAtBoot(iface string) bool {
	b, err := os.ReadFile(fingerprintState)
	if err != nil {
		return false
	}
	f := strings.Fields(string(b))
	if len(f) != 2 || f[0] != iface {
		return false
	}
	cur, err := os.ReadFile("/sys/class/net/" + iface + "/address")
	return err == nil && strings.EqualFold(strings.TrimSpace(string(cur)), f[1])
}

// applyFingerprint applies the WAN fingerprint-reduction settings and returns
// a function that undoes the runtime parts on shutdown. Each item is a no-op
// when it is off. Failures are logged but never stop MPVPN: fingerprint
// reduction is hardening, not a safety guarantee like the kill switch.
func applyFingerprint(f config.FingerprintConfig) func() {
	if !f.ManageDHCP() {
		hostcfg.DefaultDHCP.Remove() // switched off: no stale identity files
	}
	if !f.Enabled() {
		return func() {}
	}
	var undo []func()

	if f.RandomizeMAC {
		if macSetAtBoot(f.Interface) {
			slog.Info("fingerprint: WAN MAC was randomised at boot (before DHCP)", "interface", f.Interface)
		} else if m, err := stack.NewMACRandomizer(f.Interface); err != nil {
			slog.Error("fingerprint: WAN MAC randomisation unavailable", "error", err)
		} else if _, err := m.Apply(); err != nil {
			slog.Error("fingerprint: could not randomise the WAN MAC", "interface", f.Interface, "error", err)
		} else {
			// Changed while running (the router has already seen the factory
			// MAC): routes are kept; enable the mpvpn-fingerprint service so
			// the next boot sets it before DHCP.
			slog.Warn("fingerprint: WAN MAC changed at runtime – the DHCP server already saw the factory MAC; enable the mpvpn-fingerprint boot service (rc-update add mpvpn-fingerprint boot) so it is set before DHCP", "interface", f.Interface)
			undo = append(undo, m.Restore)
		}
	}

	if f.ManageDHCP() {
		if err := hostcfg.DefaultDHCP.Apply(dhcpIdentity(f)); err != nil {
			slog.Error("fingerprint: could not write the WAN DHCP-client identity", "error", err)
		} else {
			if !hostcfg.Referenced("/etc/network/interfaces") {
				slog.Warn("fingerprint: /etc/network/interfaces does not read the DHCP identity – add to the WAN interface: " +
					`udhcpc-opts "$(cat /etc/mpvpn/dhcp/$IFACE.opts 2>/dev/null)" and dhcp-hostname $(/usr/local/bin/mpvpn-dhcp-hostname)`)
			}
			slog.Info("fingerprint: WAN DHCP-client identity active", "interface", f.Interface,
				"send_hostname", dhcpIdentity(f).SendHostname, "client_id", f.DHCPClientID != "", "vendor_class", f.DHCPVendorClass != "")
			undo = append(undo, hostcfg.DefaultDHCP.RestoreHostname)
		}
	}

	if f.NormalizeTTL > 0 {
		if err := stack.SetNormalizeTTL(f.NormalizeTTL); err != nil {
			slog.Error("fingerprint: could not install the TTL normalisation rule", "ttl", f.NormalizeTTL, "error", err)
		} else {
			slog.Info("fingerprint: outbound IPv4 TTL normalised", "ttl", f.NormalizeTTL)
			undo = append(undo, func() {
				if err := stack.SetNormalizeTTL(0); err != nil {
					slog.Warn("fingerprint: could not remove the TTL normalisation rule", "error", err)
				}
			})
		}
	}

	return func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
}

func sameSSH(a, b config.SSHConfig) bool {
	return a.Managed == b.Managed && a.Port == b.Port && a.PasswordAuth == b.PasswordAuth && a.User == b.User && strings.Join(a.Keys, "\n") == strings.Join(b.Keys, "\n")
}
