package providers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Mullvad: the account number registers one WireGuard key for the whole
// account (POST api.mullvad.net/wg, a device slot – up to 5); every Mullvad
// uplink uses that key with the address it got. Relays from the public
// list. Tunnel addresses 10.64.0.0/10, so MPVPN's post-quantum key exchange
// (pq_auto) works on them automatically. Like mullvad/mullvad-wg.sh.

// Mullvad-specific on top: multihop (Server.Entry – enter at one relay,
// exit at another: Endpoint = entry relay : multihop_port of the exit relay,
// PublicKey of the exit relay; the same account key) and the SOCKS5 proxies
// every relay runs (SOCKSRelays; used by SOCKS5 uplinks through a Mullvad
// tunnel). Both from the public relay list.

// Mullvad endpoints (replaced in tests).
var (
	MullvadRelays = "https://api.mullvad.net/www/relays/wireguard/"
	MullvadWG     = "https://api.mullvad.net/wg"
)

type mullvad struct{ list cache }

func init() { register(&mullvad{}) }

func (*mullvad) ID() string                  { return "mullvad" }
func (*mullvad) Name() string                { return "Mullvad" }
func (*mullvad) Fields() []Field             { return []Field{{Key: "account", Secret: true}} }
func (*mullvad) RefreshEvery() time.Duration { return 0 }
func (*mullvad) Protocols() []string         { return []string{ProtoWireGuard} }
func (*mullvad) SharedKey() bool             { return true }

// Mullvad's API (relay list, key registration, multihop, SOCKS5 list) can
// be switched off: mullvad_api in the config, or -set mullvad_api=no
// (docs/anbieter-assistent.md). Default on. Mullvad did not agree to the use
// of its API through MPVPN (reply of 20.11.2026); from 20.12.2026 the
// assistant uses it anyway, as its own app and mullvad-wg.sh do, and the
// switch turns it off at once should that be needed. WireGuard uplinks with
// Mullvad work either way: a running tunnel or an imported .conf needs no
// API call.
var mullvadAPI atomic.Bool

func init() { mullvadAPI.Store(true) }

// SetMullvadAPI switches the use of Mullvad's API on or off (setting
// mullvad_api).
func SetMullvadAPI(on bool) { mullvadAPI.Store(on) }

// MullvadAPIAllowed reports whether the assistant may call Mullvad's API.
func MullvadAPIAllowed() bool { return mullvadAPI.Load() }

// ErrMullvadOff is returned instead of any Mullvad API call while the
// switch is off.
var ErrMullvadOff = errors.New("Mullvad API switched off (setting mullvad_api=no)")

// Unavailable is shown in the provider list instead of the assistant.
func (*mullvad) Unavailable() string {
	if MullvadAPIAllowed() {
		return ""
	}
	return ErrMullvadOff.Error()
}

func mullvadGate() error {
	if MullvadAPIAllowed() {
		return nil
	}
	return ErrMullvadOff
}

// mullvadRelay is one WireGuard relay of the public list.
type mullvadRelay struct {
	Hostname     string `json:"hostname"`
	Country      string `json:"country_code"`
	CountryName  string `json:"country_name"`
	City         string `json:"city_code"`
	CityName     string `json:"city_name"`
	Active       bool   `json:"active"`
	Owned        bool   `json:"owned"`
	IPv4         string `json:"ipv4_addr_in"`
	PubKey       string `json:"pubkey"`
	MultihopPort int    `json:"multihop_port"`
	SocksName    string `json:"socks_name"`
	SocksPort    int    `json:"socks_port"`
}

func (m *mullvad) relays(ctx context.Context) ([]mullvadRelay, error) {
	if err := mullvadGate(); err != nil {
		return nil, err
	}
	d, err := m.list.get(30*time.Minute, func() (any, error) {
		req, _ := http.NewRequest(http.MethodGet, MullvadRelays, nil)
		var l []mullvadRelay
		err := getJSON(ctx, httpClient(nil), req, &l)
		var act []mullvadRelay
		for _, r := range l {
			if r.Active && r.PubKey != "" && r.IPv4 != "" {
				act = append(act, r)
			}
		}
		if err == nil && len(act) == 0 {
			err = errors.New("Mullvad: the relay list is empty")
		}
		return act, err
	})
	if err != nil {
		return nil, err
	}
	return d.([]mullvadRelay), nil
}

func (m *mullvad) relay(ctx context.Context, host string) (mullvadRelay, bool) {
	l, err := m.relays(ctx)
	if err != nil {
		return mullvadRelay{}, false
	}
	for _, r := range l {
		if r.Hostname == host {
			return r, true
		}
	}
	return mullvadRelay{}, false
}

// SOCKSRelays lists the SOCKS5 proxies of the Mullvad relays of a country
// (and city): reachable only through a Mullvad WireGuard tunnel, they let
// connections exit at that relay (docs/mullvad-spezifisch.md).
func SOCKSRelays(ctx context.Context, country, city string) ([]Server, error) {
	m := All["mullvad"].(*mullvad)
	l, err := m.relays(ctx)
	if err != nil {
		return nil, err
	}
	var out []Server
	for _, r := range l {
		if r.SocksName == "" || !strings.EqualFold(r.Country, country) || (city != "" && r.City != city) {
			continue
		}
		port := r.SocksPort
		if port == 0 {
			port = 1080
		}
		out = append(out, Server{ID: r.Hostname, Name: r.Hostname, Host: fmt.Sprintf("%s:%d", r.SocksName, port), Country: strings.ToUpper(r.Country), City: r.CityName, CityID: r.City, Load: -1})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("Mullvad has no SOCKS5 proxies in %s %s", country, city)
	}
	return out, nil
}

func (m *mullvad) Locations(ctx context.Context) ([]Location, error) {
	l, err := m.relays(ctx)
	if err != nil {
		return nil, err
	}
	by := map[string]*Location{}
	idx := map[string]int{}
	for _, r := range l {
		cc := strings.ToUpper(r.Country)
		if by[cc] == nil {
			by[cc] = &Location{Code: cc, Name: r.CountryName}
		}
		k := cc + "|" + r.City
		if i, ok := idx[k]; ok {
			by[cc].Cities[i].Servers++
			continue
		}
		idx[k] = len(by[cc].Cities)
		by[cc].Cities = append(by[cc].Cities, City{ID: r.City, Name: r.CityName, Servers: 1})
	}
	var out []Location
	for _, loc := range by {
		sort.Slice(loc.Cities, func(i, j int) bool { return loc.Cities[i].Name < loc.Cities[j].Name })
		out = append(out, *loc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *mullvad) Servers(ctx context.Context, country, city, _ string, limit int) ([]Server, error) {
	l, err := m.relays(ctx)
	if err != nil {
		return nil, err
	}
	var out []Server
	for _, r := range l {
		if !strings.EqualFold(r.Country, country) || (city != "" && r.City != city) {
			continue
		}
		out = append(out, Server{ID: r.Hostname, Name: r.Hostname, Host: r.Hostname, IP: r.IPv4, Country: strings.ToUpper(r.Country),
			City: r.CityName, CityID: r.City, Load: -1, Proto: ProtoWireGuard, PubKey: r.PubKey})
	}
	// Mullvad's own servers first (owned = no rented hardware)
	sort.SliceStable(out, func(i, j int) bool {
		ri, _ := m.relay(ctx, out[i].Host)
		rj, _ := m.relay(ctx, out[j].Host)
		return ri.Owned && !rj.Owned
	})
	if len(out) == 0 {
		return nil, fmt.Errorf("Mullvad has no WireGuard servers in %s %s", country, city)
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// register adds the account key at Mullvad and returns its IPv4 address.
func (m *mullvad) register(ctx context.Context, account, priv string) (string, error) {
	if err := mullvadGate(); err != nil {
		return "", err
	}
	pub, err := PublicKey(priv)
	if err != nil {
		return "", err
	}
	form := url.Values{"account": {account}, "pubkey": {pub}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, MullvadWG, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", userAgent)
	resp, err := httpClient(nil).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	text := strings.TrimSpace(string(b))
	// answer: "10.67.12.34/32,fc00:bbbb:bbbb:bb01::4:c22/128" or an error text
	for _, part := range strings.Split(text, ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(part)); err == nil && p.Addr().Is4() {
			return p.Addr().String(), nil
		}
	}
	if strings.Contains(strings.ToLower(text), "account") && strings.Contains(strings.ToLower(text), "not") {
		return "", ErrAuth
	}
	if text == "" {
		text = resp.Status
	}
	return "", fmt.Errorf("Mullvad: %s", text)
}

func (m *mullvad) CheckAccount(ctx context.Context, a Account) (Account, error) {
	if err := mullvadGate(); err != nil {
		return nil, err
	}
	acct := strings.ReplaceAll(strings.TrimSpace(a["account"]), " ", "")
	if len(acct) != 16 || strings.Trim(acct, "0123456789") != "" {
		return nil, errors.New("Mullvad: the account number has 16 digits")
	}
	out := Account{"account": acct}
	if a["_wgkey"] != "" && a["_addr"] != "" {
		out["_wgkey"], out["_addr"] = a["_wgkey"], a["_addr"]
		return out, nil // already registered
	}
	priv, err := NewKey()
	if err != nil {
		return nil, err
	}
	addr, err := m.register(ctx, acct, priv)
	if err != nil {
		return nil, err
	}
	out["_wgkey"], out["_addr"] = priv, addr
	return out, nil
}

func (m *mullvad) Config(ctx context.Context, a Account, s Server, _ string) (string, error) {
	if err := mullvadGate(); err != nil {
		return "", err
	}
	priv, addr := a["_wgkey"], a["_addr"]
	if priv == "" || addr == "" {
		var err error
		if priv, err = NewKey(); err != nil {
			return "", err
		}
		if addr, err = m.register(ctx, a["account"], priv); err != nil {
			return "", err
		}
	}
	exit, ok := m.relay(ctx, s.Host)
	if !ok {
		if s.PubKey == "" || s.IP == "" {
			return "", fmt.Errorf("Mullvad: server %s is not offered any more", s.Host)
		}
		exit = mullvadRelay{Hostname: s.Host, IPv4: s.IP, PubKey: s.PubKey}
	}
	endpoint := exit.IPv4 + ":51820"
	if s.Entry != "" {
		// multihop: in at a relay of the entry place, out at the exit relay
		entry, err := m.entryRelay(ctx, s.Entry, exit.Hostname)
		if err != nil {
			return "", err
		}
		if exit.MultihopPort == 0 {
			return "", fmt.Errorf("Mullvad: %s offers no multihop port", exit.Hostname)
		}
		endpoint = fmt.Sprintf("%s:%d", entry.IPv4, exit.MultihopPort)
	}
	return wgConf(priv, addr+"/32", []string{"10.64.0.1"}, exit.PubKey, endpoint), nil
}

// entryRelay picks the entry relay: a hostname, or a place "cc" / "cc-city"
// (its first active relay, Mullvad's own servers first), never the exit.
func (m *mullvad) entryRelay(ctx context.Context, entry, exit string) (mullvadRelay, error) {
	if r, ok := m.relay(ctx, entry); ok && r.Hostname != exit {
		return r, nil
	}
	cc, city, _ := strings.Cut(strings.ToLower(entry), "-")
	l, err := m.relays(ctx)
	if err != nil {
		return mullvadRelay{}, err
	}
	var best *mullvadRelay
	for i := range l {
		r := &l[i]
		if r.Hostname == exit || r.Country != cc || (city != "" && r.City != city) {
			continue
		}
		if best == nil || (r.Owned && !best.Owned) {
			best = r
		}
	}
	if best == nil {
		return mullvadRelay{}, fmt.Errorf("Mullvad: no entry relay in %s", entry)
	}
	return *best, nil
}
