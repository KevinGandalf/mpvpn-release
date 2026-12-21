package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/providers"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// Shell side of the provider assistant (docs/anbieter-assistent.md):
//
//	mpvpn-pro -provider-locations pia
//	mpvpn-pro -provider-servers nordvpn/DE[/CITY-ID] [-provider-proto openvpn_udp]
//	mpvpn-pro -provider-add pia/DE/de_berlin [-provider-count 2] [-provider-proto …] < login   (username=… password=… or token=…; key=@file reads a file)
//	mpvpn-pro -provider-refresh UPLINK

func provSpec(spec string) (providers.Provider, string, string, error) {
	f := strings.Split(strings.TrimSpace(spec), "/")
	p := providers.All[strings.ToLower(f[0])]
	if p == nil {
		var ids []string
		for _, x := range providers.List() {
			ids = append(ids, x.ID())
		}
		return nil, "", "", fmt.Errorf("unknown provider %q (%s)", f[0], strings.Join(ids, ", "))
	}
	country, city := "", ""
	if len(f) > 1 {
		country = strings.ToUpper(f[1])
	}
	if len(f) > 2 {
		city = f[2]
	}
	return p, country, city, nil
}

func runProviderLocations(cfgPath, id string) int {
	providerSwitches(cfgPath)
	p, _, _, err := provSpec(id)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	locs, err := p.Locations(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "COUNTRY\tCITY-ID\tCITY\tSERVERS")
	for _, l := range locs {
		for _, c := range l.Cities {
			fmt.Fprintf(w, "%s %s\t%s\t%s\t%d\n", l.Code, l.Name, c.ID, c.Name, c.Servers)
		}
	}
	_ = w.Flush()
	return 0
}

func runProviderServers(cfgPath, spec, proto string) int {
	providerSwitches(cfgPath)
	p, country, city, err := provSpec(spec)
	if err == nil && country == "" {
		err = fmt.Errorf("PROVIDER/COUNTRY[/CITY-ID], e.g. nordvpn/DE")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if proto == "" {
		proto = p.Protocols()[0]
	}
	ss, err := p.Servers(ctx, country, city, proto, 15)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "SERVER\tADDRESS\tCITY\tLOAD")
	for _, s := range ss {
		load := "-"
		if s.Load >= 0 {
			load = fmt.Sprintf("%d %%", s.Load)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.Host, s.IP, s.City, load)
	}
	_ = w.Flush()
	return 0
}

func openProviderDB(cfgPath string) (*store.Store, error) {
	cfg, err := config.LoadWithPassword(cfgPath, config.PasswordFromEnv(cfgPath))
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	dbPath := adminDBPath(cfgPath, "")
	if dbPath == "" {
		dbPath = cfg.Admin.DBPath
	}
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, fmt.Errorf("admin database: %w", err)
	}
	key, err := mpvcrypto.LoadOrCreateMasterKey(cfg.Admin.MasterKey)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("master key: %w", err)
	}
	db.SetMasterKey(key)
	applyStoredSettings(db, cfg) // provider switches such as mullvad_api
	return db, nil
}

// providerSwitches applies the provider settings of the config file and the
// admin database (mullvad_api) for the shell commands that need neither
// otherwise. Best effort: without them the defaults apply.
func providerSwitches(cfgPath string) {
	if db, err := openProviderDB(cfgPath); err == nil {
		db.Close()
	} else if cfg, err := config.LoadWithPassword(cfgPath, config.PasswordFromEnv(cfgPath)); err == nil {
		providers.SetMullvadAPI(cfg.MullvadAPIOn())
	}
}

func signalRunning() {
	for _, pid := range runningMPVPN() {
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
}

func runProviderAdd(cfgPath, spec string, count int, servers, proto string) int {
	p, country, city, err := provSpec(spec)
	if err == nil && country == "" {
		err = fmt.Errorf("PROVIDER/COUNTRY[/CITY-ID], e.g. pia/DE/de_berlin")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	db, err := openProviderDB(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer db.Close()
	m := providers.NewManager(db, nil, func(string) (bool, bool) { return false, false })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	// credentials from stdin (key=value lines) when given
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice == 0 {
		a := providers.Account{}
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			if k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "="); ok {
				v = strings.TrimSpace(v)
				if strings.HasPrefix(v, "@") { // a file, e.g. ikev2_ca=@surfshark_ikev2.crt
					b, err := os.ReadFile(v[1:])
					if err != nil {
						fmt.Fprintln(os.Stderr, err)
						return 1
					}
					v = string(b)
				}
				a[strings.ToLower(strings.TrimSpace(k))] = v
			}
		}
		if len(a) > 0 {
			// fields not given keep their stored value (add a second part later)
			if old, _ := m.Account(p.ID()); old != nil {
				for _, f := range p.Fields() {
					if _, given := a[f.Key]; !given {
						a[f.Key] = old[f.Key]
					}
				}
			}
			if err := m.SetAccount(ctx, p.ID(), a); err != nil {
				fmt.Fprintln(os.Stderr, "login:", err)
				return 1
			}
			fmt.Println("login stored (encrypted)")
		}
	}
	req := providers.CreateRequest{Country: country, City: city, Count: count, Proto: proto}
	if servers != "" {
		req.Servers = strings.Split(servers, ",")
	}
	res, err := m.Create(ctx, p.ID(), req)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	rc := 0
	for _, r := range res {
		if r.Error != "" {
			fmt.Printf("%s: %s\n", r.Server, r.Error)
			rc = 1
			continue
		}
		fmt.Printf("uplink %s created (%s, %s)\n", r.Uplink, r.Server, r.City)
	}
	signalRunning()
	return rc
}

func runProviderRefresh(cfgPath, uplink string) int {
	db, err := openProviderDB(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer db.Close()
	m := providers.NewManager(db, nil, func(string) (bool, bool) { return false, false })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	changed, err := m.Refresh(ctx, uplink)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if changed {
		fmt.Println("renewed – profile changed, applied")
		signalRunning()
	} else {
		fmt.Println("renewed – profile unchanged")
	}
	return 0
}
