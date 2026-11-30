package providers

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// NordVPN: the access token from the account (Nord Account → NordVPN →
// "Set up NordVPN manually" → access token) gives the NordLynx (WireGuard)
// private key; servers with their WireGuard public key come from the
// public server API. The key does not expire. Port of
// github.com/KevinGandalf/Get-NordVPN-Wireguard-Config.

// NordAPI is the API base (replaced in tests).
var NordAPI = "https://api.nordvpn.com"

type nord struct{ countries cache }

func init() { register(&nord{}) }

func (*nord) ID() string                  { return "nordvpn" }
func (*nord) Name() string                { return "NordVPN" }
func (*nord) Fields() []Field             { return []Field{{Key: "token", Secret: true}} }
func (*nord) RefreshEvery() time.Duration { return 0 }
func (*nord) Protocols() []string         { return []string{ProtoWireGuard, ProtoOpenVPNUDP, ProtoOpenVPNTCP} }

type nordCountry struct {
	ID     int    `json:"id"`
	Name   string `json:"name"`
	Code   string `json:"code"`
	Cities []struct {
		ID          int    `json:"id"`
		Name        string `json:"name"`
		ServerCount int    `json:"serverCount"`
	} `json:"cities"`
}

func (n *nord) list(ctx context.Context) ([]nordCountry, error) {
	d, err := n.countries.get(time.Hour, func() (any, error) {
		req, _ := http.NewRequest(http.MethodGet, NordAPI+"/v1/servers/countries", nil)
		var cs []nordCountry
		err := getJSON(ctx, httpClient(nil), req, &cs)
		return cs, err
	})
	if err != nil {
		return nil, err
	}
	return d.([]nordCountry), nil
}

func (n *nord) Locations(ctx context.Context) ([]Location, error) {
	cs, err := n.list(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Location, 0, len(cs))
	for _, c := range cs {
		l := Location{Code: c.Code, Name: c.Name}
		for _, ci := range c.Cities {
			l.Cities = append(l.Cities, City{ID: strconv.Itoa(ci.ID), Name: ci.Name, Servers: ci.ServerCount})
		}
		sort.Slice(l.Cities, func(i, j int) bool { return l.Cities[i].Name < l.Cities[j].Name })
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

type nordServer struct {
	Name      string `json:"name"`
	Hostname  string `json:"hostname"`
	Station   string `json:"station"`
	Load      int    `json:"load"`
	Status    string `json:"status"`
	Locations []struct {
		Country struct {
			Code string `json:"code"`
			City struct {
				ID   int    `json:"id"`
				Name string `json:"name"`
			} `json:"city"`
		} `json:"country"`
	} `json:"locations"`
	Technologies []struct {
		Identifier string `json:"identifier"`
		Metadata   []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"metadata"`
	} `json:"technologies"`
}

func (n *nord) Servers(ctx context.Context, country, city, proto string, limit int) ([]Server, error) {
	if proto == "" {
		proto = ProtoWireGuard
	}
	tech := "wireguard_udp"
	if proto != ProtoWireGuard {
		tech = proto
	}
	cs, err := n.list(ctx)
	if err != nil {
		return nil, err
	}
	cid := 0
	for _, c := range cs {
		if strings.EqualFold(c.Code, country) {
			cid = c.ID
		}
	}
	if cid == 0 {
		return nil, fmt.Errorf("NordVPN has no servers in %q", country)
	}
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	q := url.Values{}
	q.Set("filters[servers_technologies][identifier]", tech)
	q.Set("filters[country_id]", strconv.Itoa(cid))
	if city != "" {
		q.Set("filters[country_city_id]", city)
	}
	q.Set("limit", strconv.Itoa(limit))
	req, _ := http.NewRequest(http.MethodGet, NordAPI+"/v1/servers/recommendations?"+q.Encode(), nil)
	var ss []nordServer
	if err := getJSON(ctx, httpClient(nil), req, &ss); err != nil {
		return nil, err
	}
	var out []Server
	for _, s := range ss {
		if s.Status != "" && s.Status != "online" {
			continue
		}
		pub, has := "", false
		for _, t := range s.Technologies {
			if t.Identifier == tech {
				has = true
			}
			if t.Identifier == "wireguard_udp" {
				for _, m := range t.Metadata {
					if m.Name == "public_key" {
						pub = m.Value
					}
				}
			}
		}
		if !has || s.Station == "" || (proto == ProtoWireGuard && pub == "") {
			continue
		}
		sv := Server{ID: s.Hostname, Name: s.Name, Host: s.Hostname, IP: s.Station, Load: s.Load, PubKey: pub, Country: strings.ToUpper(country), Proto: proto}
		if len(s.Locations) > 0 {
			sv.City, sv.CityID = s.Locations[0].Country.City.Name, strconv.Itoa(s.Locations[0].Country.City.ID)
		}
		out = append(out, sv)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Load < out[j].Load })
	return out, nil
}

type nordCreds struct {
	Key      string `json:"nordlynx_private_key"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func (n *nord) creds(ctx context.Context, a Account) (*nordCreds, error) {
	tok := strings.TrimSpace(a["token"])
	if tok == "" {
		return nil, errors.New("NordVPN: access token missing")
	}
	req, _ := http.NewRequest(http.MethodGet, NordAPI+"/v1/users/services/credentials", nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("token:"+tok)))
	var r nordCreds
	if err := getJSON(ctx, httpClient(nil), req, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (n *nord) privateKey(ctx context.Context, a Account) (string, error) {
	r, err := n.creds(ctx, a)
	if err != nil {
		return "", err
	}
	if _, err := PublicKey(r.Key); err != nil {
		return "", errors.New("NordVPN: no WireGuard (NordLynx) key in the answer – is the subscription active?")
	}
	return r.Key, nil
}

func (n *nord) CheckAccount(ctx context.Context, a Account) (Account, error) {
	_, err := n.privateKey(ctx, a)
	return a, err
}

// NordOVPN is where NordVPN publishes the OpenVPN profile of each server.
var NordOVPN = "https://downloads.nordcdn.com/configs/files"

func (n *nord) Config(ctx context.Context, a Account, s Server, _ string) (string, error) {
	if s.Proto == ProtoOpenVPNUDP || s.Proto == ProtoOpenVPNTCP {
		c, err := n.creds(ctx, a)
		if err != nil {
			return "", err
		}
		if c.Username == "" || c.Password == "" {
			return "", errors.New("NordVPN: no service credentials (OpenVPN) in the answer")
		}
		kind := strings.TrimPrefix(s.Proto, "openvpn_")
		prof, err := fetchText(ctx, fmt.Sprintf("%s/ovpn_%s/servers/%s.%s.ovpn", NordOVPN, kind, s.Host, kind))
		if err != nil {
			return "", fmt.Errorf("NordVPN OpenVPN profile of %s: %w", s.Host, err)
		}
		return withCredentials(prof, c.Username, c.Password), nil
	}
	if s.PubKey == "" {
		// a refresh knows only the host: look the server up again
		ss, err := n.Servers(ctx, s.Country, s.CityID, ProtoWireGuard, 50)
		if err != nil {
			return "", err
		}
		for _, x := range ss {
			if x.Host == s.Host {
				s = x
			}
		}
		if s.PubKey == "" {
			return "", fmt.Errorf("NordVPN: server %s is not offered any more", s.Host)
		}
	}
	priv, err := n.privateKey(ctx, a)
	if err != nil {
		return "", err
	}
	return wgConf(priv, "10.5.0.2/32", []string{"103.86.96.100", "103.86.99.100"}, s.PubKey, s.IP+":51820"), nil
}
