package providers

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/ikev2conf"
)

// Surfshark: the server list (countries, cities, load, WireGuard keys) and
// the OpenVPN profiles (one ZIP) are public. What belongs to the account
// comes from the Surfshark manual-setup page, because Surfshark has no API
// for it outside its apps:
//   - WireGuard: the private key of a key pair made there (Surfshark keeps
//     the public key; every Surfshark WireGuard uplink uses it),
//   - OpenVPN and IKEv2: the service credentials (not the e-mail/password),
//   - IKEv2 optionally the CA file surfshark_ikev2.crt (empty = system roots).
// Each part is optional; the protocols work for which the account has data.

// Surfshark endpoints (replaced in tests).
var (
	SurfsharkClusters = "https://api.surfshark.com/v4/server/clusters/generic"
	SurfsharkOVPN     = "https://my.surfshark.com/vpn/api/v1/server/configurations"
)

type surfshark struct{ list, ovpn cache }

func init() { register(&surfshark{}) }

func (*surfshark) ID() string   { return "surfshark" }
func (*surfshark) Name() string { return "Surfshark" }
func (*surfshark) Fields() []Field {
	return []Field{
		{Key: "private_key", Secret: true, Optional: true, Protos: []string{ProtoWireGuard}},
		{Key: "username", Optional: true, Protos: []string{ProtoOpenVPNUDP, ProtoOpenVPNTCP, ProtoIPsec}},
		{Key: "password", Secret: true, Optional: true, Protos: []string{ProtoOpenVPNUDP, ProtoOpenVPNTCP, ProtoIPsec}},
		{Key: "ikev2_ca", Optional: true, Multiline: true, Protos: []string{ProtoIPsec}},
	}
}
func (*surfshark) RefreshEvery() time.Duration { return 0 }
func (*surfshark) Protocols() []string {
	return []string{ProtoWireGuard, ProtoOpenVPNUDP, ProtoOpenVPNTCP, ProtoIPsec}
}

type ssCluster struct {
	Country        string `json:"country"`
	CountryCode    string `json:"countryCode"`
	Location       string `json:"location"`
	Load           int    `json:"load"`
	ConnectionName string `json:"connectionName"`
	PubKey         string `json:"pubKey"`
}

func (s *surfshark) clusters(ctx context.Context) ([]ssCluster, error) {
	d, err := s.list.get(30*time.Minute, func() (any, error) {
		req, _ := http.NewRequest(http.MethodGet, SurfsharkClusters, nil)
		var cs []ssCluster
		err := getJSON(ctx, httpClient(nil), req, &cs)
		return cs, err
	})
	if err != nil {
		return nil, err
	}
	return d.([]ssCluster), nil
}

func ssCityID(c ssCluster) string {
	return strings.Trim(nameJunk.ReplaceAllString(strings.ToLower(c.Location), "-"), "-")
}

func (s *surfshark) Locations(ctx context.Context) ([]Location, error) {
	cs, err := s.clusters(ctx)
	if err != nil {
		return nil, err
	}
	by := map[string]*Location{}
	idx := map[string]int{}
	for _, c := range cs {
		cc := strings.ToUpper(c.CountryCode)
		if by[cc] == nil {
			by[cc] = &Location{Code: cc, Name: c.Country}
		}
		k := cc + "|" + ssCityID(c)
		if i, ok := idx[k]; ok {
			by[cc].Cities[i].Servers++
			continue
		}
		idx[k] = len(by[cc].Cities)
		by[cc].Cities = append(by[cc].Cities, City{ID: ssCityID(c), Name: c.Location, Servers: 1})
	}
	var out []Location
	for _, l := range by {
		sort.Slice(l.Cities, func(i, j int) bool { return l.Cities[i].Name < l.Cities[j].Name })
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (s *surfshark) Servers(ctx context.Context, country, city, proto string, limit int) ([]Server, error) {
	cs, err := s.clusters(ctx)
	if err != nil {
		return nil, err
	}
	if proto == "" {
		proto = ProtoWireGuard
	}
	var out []Server
	for _, c := range cs {
		if !strings.EqualFold(c.CountryCode, country) || (city != "" && ssCityID(c) != city) {
			continue
		}
		if proto == ProtoWireGuard && c.PubKey == "" {
			continue
		}
		out = append(out, Server{ID: c.ConnectionName, Name: c.ConnectionName, Host: c.ConnectionName, IP: c.ConnectionName,
			Country: strings.ToUpper(c.CountryCode), City: c.Location, CityID: ssCityID(c), Load: c.Load, Proto: proto, PubKey: c.PubKey})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("Surfshark has no servers in %s %s", country, city)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Load < out[j].Load })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *surfshark) CheckAccount(_ context.Context, a Account) (Account, error) {
	out := Account{}
	for _, f := range s.Fields() {
		out[f.Key] = strings.TrimSpace(a[f.Key])
	}
	if k := out["private_key"]; k != "" {
		if _, err := PublicKey(k); err != nil {
			return nil, errors.New("Surfshark: the private key is not a WireGuard key (44 characters, base64)")
		}
	}
	if (out["username"] == "") != (out["password"] == "") {
		return nil, errors.New("Surfshark: the service credentials need user name and password")
	}
	if out["private_key"] == "" && out["username"] == "" {
		return nil, errors.New("Surfshark: enter the WireGuard private key and/or the service credentials")
	}
	if ca := out["ikev2_ca"]; ca != "" {
		if _, err := ikev2conf.CAToPEM([]byte(ca)); err != nil {
			return nil, fmt.Errorf("Surfshark IKEv2 certificate: %w", err)
		}
	}
	return out, nil
}

// profiles loads the public OpenVPN ZIP (all servers, both transports).
func (s *surfshark) profiles(ctx context.Context) (map[string]string, error) {
	d, err := s.ovpn.get(6*time.Hour, func() (any, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, SurfsharkOVPN, nil)
		req.Header.Set("User-Agent", userAgent)
		resp, err := httpClient(nil).Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("Surfshark OpenVPN profiles: HTTP %d", resp.StatusCode)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if err != nil {
			return nil, err
		}
		zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return nil, fmt.Errorf("Surfshark OpenVPN profiles: %w", err)
		}
		m := map[string]string{}
		for _, f := range zr.File {
			if !strings.HasSuffix(f.Name, ".ovpn") || f.UncompressedSize64 > 1<<20 {
				continue
			}
			r, err := f.Open()
			if err != nil {
				continue
			}
			t, _ := io.ReadAll(io.LimitReader(r, 1<<20))
			r.Close()
			m[f.Name[strings.LastIndex(f.Name, "/")+1:]] = string(t)
		}
		if len(m) == 0 {
			return nil, errors.New("Surfshark OpenVPN profiles: the archive is empty")
		}
		return m, nil
	})
	if err != nil {
		return nil, err
	}
	return d.(map[string]string), nil
}

func (s *surfshark) Config(ctx context.Context, a Account, srv Server, _ string) (string, error) {
	switch srv.Proto {
	case ProtoOpenVPNUDP, ProtoOpenVPNTCP:
		if a["username"] == "" || a["password"] == "" {
			return "", errors.New("Surfshark OpenVPN needs the service credentials – add them under Anbieter → Surfshark")
		}
		ps, err := s.profiles(ctx)
		if err != nil {
			return "", err
		}
		p, ok := ps[srv.Host+"_"+strings.TrimPrefix(srv.Proto, "openvpn_")+".ovpn"]
		if !ok {
			return "", fmt.Errorf("Surfshark has no OpenVPN profile for %s", srv.Host)
		}
		return withCredentials(p, a["username"], a["password"]), nil
	case ProtoIPsec:
		if a["username"] == "" || a["password"] == "" {
			return "", errors.New("Surfshark IKEv2 needs the service credentials – add them under Anbieter → Surfshark")
		}
		return ikev2conf.Build(srv.Host, srv.Host, a["username"], a["password"], "", "", []byte(a["ikev2_ca"]))
	default:
		if a["private_key"] == "" {
			return "", errors.New("Surfshark WireGuard needs the private key of a key pair from the Surfshark manual setup – add it under Anbieter → Surfshark")
		}
		if srv.PubKey == "" {
			ss, err := s.Servers(ctx, srv.Country, srv.CityID, ProtoWireGuard, 0)
			if err != nil {
				return "", err
			}
			for _, x := range ss {
				if x.Host == srv.Host {
					srv.PubKey = x.PubKey
				}
			}
			if srv.PubKey == "" {
				return "", fmt.Errorf("Surfshark: server %s is not offered any more", srv.Host)
			}
		}
		return wgConf(a["private_key"], "10.14.0.2/16", []string{"162.252.172.57", "149.154.159.92"}, srv.PubKey, srv.Host+":51820"), nil
	}
}
