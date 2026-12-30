package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// AirVPN: the official API (airvpn.org/api). The customer activates an API
// key in the Client Area (opt-in) and enters it here. The public status
// service lists servers with country, city, load and health (no key); the
// config generator returns a WireGuard or OpenVPN profile for one server and
// one AirVPN device (every device has its own WireGuard key; "default" exists
// on every account). MPVPN only asks for IPv4 addresses (IPv6 stays off).
// AirVPN bans IPs that send more than 600 requests in 10 minutes – the
// server list is cached, and the assistant makes one request per uplink.

// AirAPI is the API base (replaced in tests).
var AirAPI = "https://airvpn.org/api"

type air struct{ list cache }

func init() { register(&air{}) }

func (*air) ID() string   { return "airvpn" }
func (*air) Name() string { return "AirVPN" }
func (*air) Fields() []Field {
	return []Field{{Key: "api_key", Secret: true}, {Key: "device", Optional: true}}
}
func (*air) RefreshEvery() time.Duration { return 0 }
func (*air) Protocols() []string {
	return []string{ProtoWireGuard, ProtoOpenVPNUDP, ProtoOpenVPNTCP}
}

// airGenProto: the generator's protocol IDs (entry IP 1; port 1637 for
// WireGuard, 443 for OpenVPN – reachable on most networks).
var airGenProto = map[string]string{
	ProtoWireGuard:  "wireguard_1_udp_1637",
	ProtoOpenVPNUDP: "openvpn_1_udp_443",
	ProtoOpenVPNTCP: "openvpn_1_tcp_443",
}

type airServer struct {
	Name        string `json:"public_name"`
	CountryName string `json:"country_name"`
	CountryCode string `json:"country_code"`
	Location    string `json:"location"`
	Load        int    `json:"currentload"`
	Health      string `json:"health"`
	IPv4        string `json:"ip_v4_in1"`
}

func (z *air) servers(ctx context.Context) ([]airServer, error) {
	d, err := z.list.get(10*time.Minute, func() (any, error) {
		req, _ := http.NewRequest(http.MethodGet, AirAPI+"/status/?format=json", nil)
		var r struct {
			Result  string      `json:"result"`
			Servers []airServer `json:"servers"`
		}
		if err := getJSON(ctx, httpClient(nil), req, &r); err != nil {
			return nil, err
		}
		if r.Result != "ok" || len(r.Servers) == 0 {
			return nil, fmt.Errorf("AirVPN status: %s", orStr(r.Result, "no servers"))
		}
		return r.Servers, nil
	})
	if err != nil {
		return nil, err
	}
	return d.([]airServer), nil
}

func orStr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// airCityID: a stable ID for an AirVPN location ("ch-zurich").
func airCityID(s airServer) string {
	return strings.ToLower(s.CountryCode) + "-" + strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s.Location)), " ", "-")
}

func (z *air) Locations(ctx context.Context) ([]Location, error) {
	ss, err := z.servers(ctx)
	if err != nil {
		return nil, err
	}
	by := map[string]*Location{}
	cities := map[string]map[string]*City{}
	for _, s := range ss {
		c := strings.ToUpper(s.CountryCode)
		if c == "" {
			continue
		}
		if by[c] == nil {
			by[c] = &Location{Code: c, Name: s.CountryName}
			cities[c] = map[string]*City{}
		}
		id := airCityID(s)
		if cities[c][id] == nil {
			cities[c][id] = &City{ID: id, Name: s.Location}
		}
		cities[c][id].Servers++
	}
	var out []Location
	for c, l := range by {
		for _, ci := range cities[c] {
			l.Cities = append(l.Cities, *ci)
		}
		sort.Slice(l.Cities, func(i, j int) bool { return l.Cities[i].Name < l.Cities[j].Name })
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Servers: healthy servers of a country (and city), lowest load first.
func (z *air) Servers(ctx context.Context, country, city, proto string, limit int) ([]Server, error) {
	ss, err := z.servers(ctx)
	if err != nil {
		return nil, err
	}
	var out []Server
	for _, s := range ss {
		if !strings.EqualFold(s.CountryCode, country) || (city != "" && airCityID(s) != city) {
			continue
		}
		if s.Health != "" && s.Health != "ok" {
			continue
		}
		name := strings.ToLower(s.Name)
		out = append(out, Server{ID: name, Name: s.Name, Host: name, IP: s.IPv4, Country: strings.ToUpper(s.CountryCode),
			City: s.Location, CityID: airCityID(s), Load: s.Load, Proto: proto})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("AirVPN has no working server in %s %s", country, city)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Load < out[j].Load })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// get calls an API service with the key; AirVPN answers errors as JSON with
// "result"/"error" (often with HTTP 200).
func (z *air) get(ctx context.Context, service string, a Account, q url.Values) ([]byte, error) {
	key := strings.TrimSpace(a["api_key"])
	if key == "" {
		return nil, errors.New("AirVPN: API key missing")
	}
	u := AirAPI + "/" + service + "/"
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("API-KEY", key)
	req.Header.Set("User-Agent", userAgent)
	resp, err := httpClient(nil).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, ErrAuth
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("AirVPN %s: HTTP %d", service, resp.StatusCode)
	}
	if t := strings.TrimSpace(string(b)); strings.HasPrefix(t, "{") {
		var e struct {
			Result string `json:"result"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && (e.Error != "" || (e.Result != "" && e.Result != "ok")) {
			msg := orStr(e.Error, e.Result)
			if l := strings.ToLower(msg); strings.Contains(l, "no user") || strings.Contains(l, "key") || strings.Contains(l, "auth") {
				return nil, fmt.Errorf("%w (AirVPN: %s)", ErrAuth, msg)
			}
			return nil, fmt.Errorf("AirVPN %s: %s", service, msg)
		}
	}
	return b, nil
}

func (z *air) CheckAccount(ctx context.Context, a Account) (Account, error) {
	out := Account{"api_key": strings.TrimSpace(a["api_key"]), "device": strings.TrimSpace(a["device"])}
	if _, err := z.get(ctx, "userinfo", out, url.Values{"format": {"json"}}); err != nil {
		return nil, err
	}
	return out, nil
}

// Config asks the generator for one server's profile (WireGuard: the
// device's key; OpenVPN: certificates inline, no password needed).
func (z *air) Config(ctx context.Context, a Account, s Server, _ string) (string, error) {
	p := airGenProto[s.Proto]
	if p == "" {
		p = airGenProto[ProtoWireGuard]
	}
	host := strings.ToLower(strings.SplitN(s.Host, ".", 2)[0])
	if host == "" {
		return "", errors.New("AirVPN: no server")
	}
	q := url.Values{
		"protocols":       {p},
		"servers":         {host},
		"device":          {orStr(strings.TrimSpace(a["device"]), "default")},
		"system":          {"linux"},
		"resolve":         {"on"},
		"iplayer_entry":   {"ipv4"},
		"iplayer_exit":    {"ipv4"},
		"openvpn_version": {"2.6"},
	}
	b, err := z.get(ctx, "generator", a, q)
	if err != nil {
		return "", err
	}
	conf := strings.ReplaceAll(string(b), "\r\n", "\n")
	if s.Proto == ProtoOpenVPNUDP || s.Proto == ProtoOpenVPNTCP {
		if !strings.Contains(conf, "<ca>") || !strings.Contains(conf, "remote ") {
			return "", fmt.Errorf("AirVPN: no OpenVPN profile for %s in the answer", host)
		}
		return conf, nil
	}
	if !strings.Contains(conf, "[Interface]") || PrivateKeyOf(conf) == "" {
		return "", fmt.Errorf("AirVPN: no WireGuard profile for %s in the answer", host)
	}
	return ipv4Only(conf), nil
}

// ipv4Only drops IPv6 addresses from Address, DNS and AllowedIPs of a
// wg-quick profile (MPVPN keeps IPv6 off; AirVPN hands out both).
func ipv4Only(conf string) string {
	var out []string
	for _, l := range strings.Split(conf, "\n") {
		k, v, ok := strings.Cut(l, "=")
		key := strings.ToLower(strings.TrimSpace(k))
		if ok && (key == "address" || key == "dns" || key == "allowedips") {
			var keep []string
			for _, x := range strings.Split(v, ",") {
				if x = strings.TrimSpace(x); x != "" && !strings.Contains(x, ":") {
					keep = append(keep, x)
				}
			}
			if len(keep) == 0 {
				continue
			}
			l = strings.TrimSpace(k) + " = " + strings.Join(keep, ", ")
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}
