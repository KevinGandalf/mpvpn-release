package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// IVPN: the account ID opens a session that registers one WireGuard key
// for the account (POST /v4/session/new with wg_public_key – what the IVPN
// daemon does at login) and returns its tunnel address. Servers from the
// public list, sorted by load. Reimplemented from the documented API, not
// copied from ivpn/desktop-app (GPL).

// IVPN endpoints (replaced in tests).
var (
	IVPNServers = "https://api.ivpn.net/v5/servers.json"
	IVPNSession = "https://api.ivpn.net/v4/session/new"
)

type ivpn struct{ list cache }

func init() { register(&ivpn{}) }

func (*ivpn) ID() string                  { return "ivpn" }
func (*ivpn) Name() string                { return "IVPN" }
func (*ivpn) Fields() []Field             { return []Field{{Key: "account", Secret: true}} }
func (*ivpn) RefreshEvery() time.Duration { return 0 }
func (*ivpn) Protocols() []string         { return []string{ProtoWireGuard} }
func (*ivpn) SharedKey() bool             { return true }

type ivpnGW struct {
	Gateway     string `json:"gateway"`
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	City        string `json:"city"`
	Hosts       []struct {
		Hostname string  `json:"hostname"`
		Host     string  `json:"host"`
		PubKey   string  `json:"public_key"`
		Load     float64 `json:"load"`
	} `json:"hosts"`
}

func (v *ivpn) gateways(ctx context.Context) ([]ivpnGW, error) {
	d, err := v.list.get(30*time.Minute, func() (any, error) {
		req, _ := http.NewRequest(http.MethodGet, IVPNServers, nil)
		var r struct {
			WireGuard []ivpnGW `json:"wireguard"`
		}
		err := getJSON(ctx, httpClient(nil), req, &r)
		return r.WireGuard, err
	})
	if err != nil {
		return nil, err
	}
	return d.([]ivpnGW), nil
}

// ivpnCityID: "Buenos Aires" → "buenos-aires"
func ivpnCityID(c string) string {
	return strings.Trim(nameJunk.ReplaceAllString(strings.ToLower(c), "-"), "-")
}

func (v *ivpn) Locations(ctx context.Context) ([]Location, error) {
	gs, err := v.gateways(ctx)
	if err != nil {
		return nil, err
	}
	by := map[string]*Location{}
	cities := map[string]int{}
	for _, g := range gs {
		if len(g.Hosts) == 0 {
			continue
		}
		c := strings.ToUpper(g.CountryCode)
		if by[c] == nil {
			by[c] = &Location{Code: c, Name: g.Country}
		}
		k := c + "|" + ivpnCityID(g.City)
		if i, ok := cities[k]; ok {
			by[c].Cities[i].Servers += len(g.Hosts)
			continue
		}
		cities[k] = len(by[c].Cities)
		by[c].Cities = append(by[c].Cities, City{ID: ivpnCityID(g.City), Name: g.City, Servers: len(g.Hosts)})
	}
	var out []Location
	for _, l := range by {
		sort.Slice(l.Cities, func(i, j int) bool { return l.Cities[i].Name < l.Cities[j].Name })
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (v *ivpn) Servers(ctx context.Context, country, city, _ string, limit int) ([]Server, error) {
	gs, err := v.gateways(ctx)
	if err != nil {
		return nil, err
	}
	var out []Server
	for _, g := range gs {
		if !strings.EqualFold(g.CountryCode, country) || (city != "" && ivpnCityID(g.City) != city) {
			continue
		}
		for _, h := range g.Hosts {
			out = append(out, Server{ID: h.Hostname, Name: h.Hostname, Host: h.Hostname, IP: h.Host, Country: strings.ToUpper(g.CountryCode),
				City: g.City, CityID: ivpnCityID(g.City), Load: int(h.Load + 0.5), Proto: ProtoWireGuard, PubKey: h.PubKey})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("IVPN has no WireGuard servers in %s %s", country, city)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Load < out[j].Load })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

var ivpnAccount = regexp.MustCompile(`^(i-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}|ivpn[A-Za-z0-9]{8})$`)

// register opens a session with the key and returns the tunnel address.
func (v *ivpn) register(ctx context.Context, account, priv string) (string, error) {
	pub, err := PublicKey(priv)
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(map[string]any{"username": account, "force": false, "wg_public_key": pub})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, IVPNSession, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := httpClient(nil).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var r struct {
		Status    int    `json:"status"`
		Message   string `json:"message"`
		WireGuard struct {
			Status    int    `json:"status"`
			Message   string `json:"message"`
			IPAddress string `json:"ip_address"`
		} `json:"wireguard"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return "", fmt.Errorf("IVPN: HTTP %d", resp.StatusCode)
	}
	switch r.Status {
	case 200:
	case 401:
		return "", ErrAuth
	case 602:
		return "", errors.New("IVPN: too many devices are logged in – log one out in the IVPN account (Devices) and try again")
	case 70001, 70002:
		return "", errors.New("IVPN: the account uses two-factor authentication – the assistant cannot log in with it; add the WireGuard file from the IVPN account by import instead")
	case 70011, 70012:
		return "", errors.New("IVPN asks for a captcha – log in once in the IVPN app or website, then try again")
	default:
		if r.Message == "" {
			r.Message = fmt.Sprintf("status %d", r.Status)
		}
		return "", fmt.Errorf("IVPN: %s", r.Message)
	}
	addr := strings.Split(r.WireGuard.IPAddress, "/")[0]
	if addr == "" {
		if r.WireGuard.Message != "" {
			return "", fmt.Errorf("IVPN WireGuard: %s", r.WireGuard.Message)
		}
		return "", errors.New("IVPN: no WireGuard address in the answer")
	}
	return addr, nil
}

func (v *ivpn) CheckAccount(ctx context.Context, a Account) (Account, error) {
	acct := strings.TrimSpace(a["account"])
	if !ivpnAccount.MatchString(acct) {
		return nil, errors.New("IVPN: the account ID looks like i-XXXX-XXXX-XXXX")
	}
	out := Account{"account": acct}
	if a["_wgkey"] != "" && a["_addr"] != "" {
		out["_wgkey"], out["_addr"] = a["_wgkey"], a["_addr"]
		return out, nil
	}
	priv, err := NewKey()
	if err != nil {
		return nil, err
	}
	addr, err := v.register(ctx, acct, priv)
	if err != nil {
		return nil, err
	}
	out["_wgkey"], out["_addr"] = priv, addr
	return out, nil
}

func (v *ivpn) Config(ctx context.Context, a Account, s Server, _ string) (string, error) {
	priv, addr := a["_wgkey"], a["_addr"]
	if priv == "" || addr == "" {
		var err error
		if priv, err = NewKey(); err != nil {
			return "", err
		}
		if addr, err = v.register(ctx, a["account"], priv); err != nil {
			return "", err
		}
	}
	if s.PubKey == "" || s.IP == "" {
		ss, err := v.Servers(ctx, s.Country, s.CityID, ProtoWireGuard, 0)
		if err != nil {
			return "", err
		}
		for _, x := range ss {
			if x.Host == s.Host {
				s = x
			}
		}
		if s.PubKey == "" {
			return "", fmt.Errorf("IVPN: server %s is not offered any more", s.Host)
		}
	}
	return wgConf(priv, addr+"/32", []string{"172.16.0.1"}, s.PubKey, s.IP+":2049"), nil
}
