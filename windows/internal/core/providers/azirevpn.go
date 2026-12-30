package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// AzireVPN: user name and password give a token; the token registers one
// WireGuard key for the account and returns its address and DNS. Every
// location has one pool host with its key. Like AzireVPN/azirevpn-cli.

// AzireAPI is the API base (replaced in tests).
var AzireAPI = "https://api.azirevpn.com/v3"

type azire struct{ list cache }

func init() { register(&azire{}) }

func (*azire) ID() string                  { return "azirevpn" }
func (*azire) Name() string                { return "AzireVPN" }
func (*azire) Fields() []Field             { return []Field{{Key: "username"}, {Key: "password", Secret: true}} }
func (*azire) RefreshEvery() time.Duration { return 0 }
func (*azire) Protocols() []string         { return []string{ProtoWireGuard} }
func (*azire) SharedKey() bool             { return true }

type azireLoc struct {
	Name    string `json:"name"`
	City    string `json:"city"`
	Country string `json:"country"`
	ISO     string `json:"iso"`
	Pool    string `json:"pool"`
	PubKey  string `json:"pubkey"`
}

func (z *azire) locs(ctx context.Context) ([]azireLoc, error) {
	d, err := z.list.get(time.Hour, func() (any, error) {
		req, _ := http.NewRequest(http.MethodGet, AzireAPI+"/locations", nil)
		var r struct {
			Status    string     `json:"status"`
			Locations []azireLoc `json:"locations"`
		}
		err := getJSON(ctx, httpClient(nil), req, &r)
		return r.Locations, err
	})
	if err != nil {
		return nil, err
	}
	return d.([]azireLoc), nil
}

func (z *azire) Locations(ctx context.Context) ([]Location, error) {
	ls, err := z.locs(ctx)
	if err != nil {
		return nil, err
	}
	by := map[string]*Location{}
	for _, l := range ls {
		c := strings.ToUpper(l.ISO)
		if by[c] == nil {
			by[c] = &Location{Code: c, Name: l.Country}
		}
		by[c].Cities = append(by[c].Cities, City{ID: l.Name, Name: l.City, Servers: 1})
	}
	var out []Location
	for _, l := range by {
		sort.Slice(l.Cities, func(i, j int) bool { return l.Cities[i].Name < l.Cities[j].Name })
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (z *azire) Servers(ctx context.Context, country, city, _ string, limit int) ([]Server, error) {
	ls, err := z.locs(ctx)
	if err != nil {
		return nil, err
	}
	var out []Server
	for _, l := range ls {
		if strings.EqualFold(l.ISO, country) && (city == "" || l.Name == city) {
			out = append(out, Server{ID: l.Name, Name: l.Name, Host: l.Pool, IP: l.Pool, Country: strings.ToUpper(l.ISO), City: l.City, CityID: l.Name, Load: -1, Proto: ProtoWireGuard, PubKey: l.PubKey})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("AzireVPN has no location in %s %s", country, city)
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

type azireResp struct {
	Status  string          `json:"status"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func (z *azire) post(ctx context.Context, path, token string, body any, out any) error {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, AzireAPI+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	var r azireResp
	err := getJSON(ctx, httpClient(nil), req, &r)
	if err != nil {
		return err
	}
	if r.Status != "success" {
		if r.Message == "" {
			r.Message = "unknown error"
		}
		return fmt.Errorf("AzireVPN: %s", r.Message)
	}
	return json.Unmarshal(r.Data, out)
}

func (z *azire) register(ctx context.Context, a Account, priv string) (addr string, dns []string, err error) {
	var tok struct {
		Key string `json:"key"`
	}
	if err := z.post(ctx, "/tokens", "", map[string]string{"device_name": "mpvpn", "username": a["username"], "password": a["password"]}, &tok); err != nil {
		return "", nil, err
	}
	if tok.Key == "" {
		return "", nil, ErrAuth
	}
	pub, err := PublicKey(priv)
	if err != nil {
		return "", nil, err
	}
	var ip struct {
		IPv4 string   `json:"ipv4_address"`
		DNS  []string `json:"dns"`
	}
	if err := z.post(ctx, "/ips", tok.Key, map[string]string{"key": pub}, &ip); err != nil {
		return "", nil, err
	}
	addr = strings.Split(ip.IPv4, "/")[0]
	if addr == "" {
		return "", nil, errors.New("AzireVPN: no address in the answer")
	}
	for _, d := range ip.DNS {
		if !strings.Contains(d, ":") {
			dns = append(dns, d)
		}
	}
	return addr, dns, nil
}

func (z *azire) CheckAccount(ctx context.Context, a Account) (Account, error) {
	out := Account{"username": strings.TrimSpace(a["username"]), "password": a["password"]}
	if a["_wgkey"] != "" && a["_addr"] != "" {
		out["_wgkey"], out["_addr"], out["_dns"] = a["_wgkey"], a["_addr"], a["_dns"]
		return out, nil
	}
	priv, err := NewKey()
	if err != nil {
		return nil, err
	}
	addr, dns, err := z.register(ctx, out, priv)
	if err != nil {
		return nil, err
	}
	out["_wgkey"], out["_addr"], out["_dns"] = priv, addr, strings.Join(dns, ",")
	return out, nil
}

func (z *azire) Config(ctx context.Context, a Account, s Server, _ string) (string, error) {
	priv, addr, dns := a["_wgkey"], a["_addr"], strings.Split(a["_dns"], ",")
	if priv == "" || addr == "" {
		var err error
		if priv, err = NewKey(); err != nil {
			return "", err
		}
		if addr, dns, err = z.register(ctx, a, priv); err != nil {
			return "", err
		}
	}
	if s.PubKey == "" {
		ss, err := z.Servers(ctx, s.Country, s.CityID, ProtoWireGuard, 0)
		if err != nil {
			return "", err
		}
		for _, x := range ss {
			if x.Host == s.Host {
				s = x
			}
		}
	}
	if s.PubKey == "" {
		return "", fmt.Errorf("AzireVPN: location %s is not offered any more", s.Host)
	}
	var d []string
	for _, x := range dns {
		if x = strings.TrimSpace(x); x != "" {
			d = append(d, x)
		}
	}
	return wgConf(priv, addr+"/32", d, s.PubKey, s.Host+":51820"), nil
}
