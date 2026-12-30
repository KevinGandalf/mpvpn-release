package providers

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Private Internet Access: user name and password give a token (valid 24 h);
// the token registers the uplink's WireGuard key on the chosen server
// (addKey on port 1337, TLS against PIA's own CA, server name = the
// server's CN). The registration does not last forever, so PIA uplinks are
// renewed regularly (default every 12 h) and right away when they stay
// down. Port of github.com/pia-foss/manual-connections (MIT).

//go:embed pia-ca.crt
var piaCA []byte

// PIA endpoints (replaced in tests).
var (
	PIATokenURL   = "https://www.privateinternetaccess.com/api/client/v2/token"
	PIAServerURL  = "https://serverlist.piaservers.net/vpninfo/servers/v6"
	piaAddKeyPort = "1337"
	piaRoots      = func() *x509.CertPool { p := x509.NewCertPool(); p.AppendCertsFromPEM(piaCA); return p }
)

type pia struct{ list cache }

func init() { register(&pia{}) }

func (*pia) ID() string                  { return "pia" }
func (*pia) Name() string                { return "Private Internet Access" }
func (*pia) Fields() []Field             { return []Field{{Key: "username"}, {Key: "password", Secret: true}} }
func (*pia) RefreshEvery() time.Duration { return 12 * time.Hour }
func (*pia) Protocols() []string         { return []string{ProtoWireGuard} }

type piaRegion struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Country string `json:"country"`
	Offline bool   `json:"offline"`
	Geo     bool   `json:"geo"`
	Servers struct {
		WG []struct {
			IP string `json:"ip"`
			CN string `json:"cn"`
		} `json:"wg"`
	} `json:"servers"`
}

func (p *pia) regions(ctx context.Context) ([]piaRegion, error) {
	d, err := p.list.get(30*time.Minute, func() (any, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, PIAServerURL, nil)
		req.Header.Set("User-Agent", userAgent)
		resp, err := httpClient(nil).Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("PIA server list: HTTP %d", resp.StatusCode)
		}
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(io.LimitReader(resp.Body, 16<<20)); err != nil {
			return nil, err
		}
		// first line JSON, then a signature
		line, _, _ := bytes.Cut(buf.Bytes(), []byte("\n"))
		var v struct {
			Regions []piaRegion `json:"regions"`
		}
		if err := json.Unmarshal(line, &v); err != nil {
			return nil, fmt.Errorf("PIA server list: %w", err)
		}
		return v.Regions, nil
	})
	if err != nil {
		return nil, err
	}
	return d.([]piaRegion), nil
}

func (p *pia) Locations(ctx context.Context) ([]Location, error) {
	rs, err := p.regions(ctx)
	if err != nil {
		return nil, err
	}
	by := map[string]*Location{}
	for _, r := range rs {
		if r.Offline || len(r.Servers.WG) == 0 {
			continue
		}
		l := by[r.Country]
		if l == nil {
			l = &Location{Code: r.Country}
			by[r.Country] = l
		}
		l.Cities = append(l.Cities, City{ID: r.ID, Name: piaCity(r), Servers: len(r.Servers.WG)})
	}
	out := make([]Location, 0, len(by))
	for _, l := range by {
		sort.Slice(l.Cities, func(i, j int) bool { return l.Cities[i].Name < l.Cities[j].Name })
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out, nil
}

// piaCity drops the country prefix of a region name ("DE Berlin" → "Berlin").
func piaCity(r piaRegion) string {
	n := strings.TrimPrefix(r.Name, r.Country+" ")
	if r.Geo {
		n += " (geo)"
	}
	return n
}

func (p *pia) Servers(ctx context.Context, country, city, _ string, limit int) ([]Server, error) {
	rs, err := p.regions(ctx)
	if err != nil {
		return nil, err
	}
	var out []Server
	for _, r := range rs {
		if r.Offline || !strings.EqualFold(r.Country, country) || (city != "" && r.ID != city) {
			continue
		}
		for _, s := range r.Servers.WG {
			out = append(out, Server{ID: s.CN, Name: s.CN, Host: s.CN, IP: s.IP, Country: r.Country, City: piaCity(r), CityID: r.ID, Load: -1, Proto: ProtoWireGuard})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("PIA has no WireGuard servers in %s %s", country, city)
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Token logs in and returns a token (valid 24 h).
func (p *pia) token(ctx context.Context, a Account) (string, error) {
	u, pw := strings.TrimSpace(a["username"]), a["password"]
	if u == "" || pw == "" {
		return "", errors.New("PIA: user name and password missing")
	}
	form := url.Values{"username": {u}, "password": {pw}}
	req, _ := http.NewRequest(http.MethodPost, PIATokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var r struct {
		Token string `json:"token"`
	}
	if err := getJSON(ctx, httpClient(nil), req, &r); err != nil {
		if errors.Is(err, ErrAuth) {
			return "", err
		}
		return "", fmt.Errorf("PIA login: %w", err)
	}
	if r.Token == "" {
		return "", ErrAuth
	}
	return r.Token, nil
}

func (p *pia) CheckAccount(ctx context.Context, a Account) (Account, error) {
	_, err := p.token(ctx, a)
	return a, err
}

type piaKey struct {
	Status     string   `json:"status"`
	ServerKey  string   `json:"server_key"`
	ServerPort int      `json:"server_port"`
	ServerIP   string   `json:"server_ip"`
	PeerIP     string   `json:"peer_ip"`
	DNS        []string `json:"dns_servers"`
	Message    string   `json:"message"`
}

func (p *pia) Config(ctx context.Context, a Account, s Server, priv string) (string, error) {
	if s.IP == "" || s.Host == "" {
		return "", errors.New("PIA: server address missing")
	}
	tok, err := p.token(ctx, a)
	if err != nil {
		return "", err
	}
	if priv == "" {
		if priv, err = NewKey(); err != nil {
			return "", err
		}
	}
	pub, err := PublicKey(priv)
	if err != nil {
		return "", err
	}
	// addKey: TLS to the server's IP, verified against PIA's CA with the
	// server's CN as name (curl --connect-to CN::IP --cacert ca.rsa.4096.crt)
	c := httpClient(func(tr *http.Transport) {
		tr.TLSClientConfig = &tls.Config{RootCAs: piaRoots(), ServerName: s.Host, MinVersion: tls.VersionTLS12}
	})
	q := url.Values{"pt": {tok}, "pubkey": {pub}}
	req, _ := http.NewRequest(http.MethodGet, "https://"+net.JoinHostPort(s.IP, piaAddKeyPort)+"/addKey?"+q.Encode(), nil)
	var r piaKey
	if err := getJSON(ctx, c, req, &r); err != nil {
		return "", fmt.Errorf("PIA addKey on %s: %w", s.Host, err)
	}
	if r.Status != "OK" || r.ServerKey == "" || r.PeerIP == "" || r.ServerPort == 0 {
		return "", fmt.Errorf("PIA addKey on %s: %s %s", s.Host, r.Status, r.Message)
	}
	var dns []string
	if len(r.DNS) > 0 {
		dns = r.DNS[:1]
	}
	return wgConf(priv, r.PeerIP+"/32", dns, r.ServerKey, net.JoinHostPort(s.IP, fmt.Sprint(r.ServerPort))), nil
}
