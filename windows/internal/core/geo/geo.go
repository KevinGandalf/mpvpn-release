// Package geo finds out where traffic leaves: the location of each uplink's
// exit IP and of the WAN (the host's own public IP).
//
// Each lookup asks a geo service *through the path it is about* – through the
// tunnel for an uplink, through the WAN for the home location – so the
// service only ever sees the address it is asked about. Results are cached
// and refreshed in the background; the admin UI never waits for a lookup.
//
// Shared VPN exit IPs (thousands of users behind one address, e.g. AdGuard)
// often hit a service's rate limit (HTTP 429). Lookup therefore walks a chain
// of services (Services) and takes the first answer; ExitIP adds IP-only
// services for when no location can be had.
package geo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Info is the location of one public IP.
type Info struct {
	IP      string  `json:"ip"`
	City    string  `json:"city,omitempty"`
	Region  string  `json:"region,omitempty"`
	Country string  `json:"country,omitempty"`
	Org     string  `json:"org,omitempty"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	At      string  `json:"at"`
}

// DialFunc dials through one path (an uplink or the WAN).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type entry struct {
	info    *Info
	lastTry time.Time
	running bool
	err     string
}

// Locator caches locations by path name ("wan" or an uplink name).
type Locator struct {
	URL      string        // default https://ipinfo.io/json
	MaxAge   time.Duration // refresh after (default 1h)
	RetryGap time.Duration // after a failure (default 2m)

	mu sync.Mutex
	m  map[string]*entry
}

func New() *Locator { return &Locator{m: map[string]*entry{}} }

// Get returns the cached location of a path (nil if unknown yet) and starts a
// background lookup when it is missing or old. dial is the path's dialer.
func (l *Locator) Get(name string, dial DialFunc) (*Info, string) {
	maxAge, gap := l.MaxAge, l.RetryGap
	if maxAge <= 0 {
		maxAge = time.Hour
	}
	if gap <= 0 {
		gap = 2 * time.Minute
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[name]
	if e == nil {
		e = &entry{}
		l.m[name] = e
	}
	stale := e.info == nil || time.Since(e.lastTry) > maxAge
	if stale && !e.running && dial != nil && (e.info != nil || e.lastTry.IsZero() || time.Since(e.lastTry) > gap) {
		e.running = true
		e.lastTry = time.Now()
		go l.lookup(name, dial)
	}
	return e.info, e.err
}

// Forget drops a path (uplink removed or its config changed).
func (l *Locator) Forget(name string) {
	l.mu.Lock()
	delete(l.m, name)
	l.mu.Unlock()
}

func (l *Locator) lookup(name string, dial DialFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	info, err := Lookup(ctx, l.URL, dial)
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[name]
	if e == nil { // forgotten meanwhile
		return
	}
	e.running = false
	if err != nil {
		e.err = err.Error()
		return
	}
	e.err = ""
	e.info = info
}

// Services are the geo services Lookup tries in order (JSON with the IP and
// coordinates; the field names of each are understood by parse).
var Services = []string{
	"https://ipinfo.io/json",
	"https://ipapi.co/json/",
	"https://ifconfig.co/json",
}

// IPServices only tell the IP (ExitIP's last resort).
var IPServices = []string{
	"https://api.ipify.org?format=json",
	"https://api.my-ip.io/v2/ip.json",
}

// Lookup asks for the location through dial: url alone if set, otherwise
// each of Services in turn until one answers (rate limits, outages).
func Lookup(ctx context.Context, url string, dial DialFunc) (*Info, error) {
	if url != "" {
		return lookupOne(ctx, url, dial, true)
	}
	var errs []string
	for _, u := range Services {
		info, err := lookupOne(ctx, u, dial, true)
		if err == nil {
			return info, nil
		}
		errs = append(errs, err.Error())
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.New(strings.Join(errs, "; "))
}

// ExitIP finds the public IP seen through dial: a full Lookup first, then the
// IP-only services. The Info has no coordinates when only those answered.
func ExitIP(ctx context.Context, dial DialFunc) (*Info, error) {
	info, err := Lookup(ctx, "", dial)
	if err == nil {
		return info, nil
	}
	errs := []string{err.Error()}
	for _, u := range IPServices {
		i, e := lookupOne(ctx, u, dial, false)
		if e == nil {
			return i, nil
		}
		errs = append(errs, e.Error())
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.New(strings.Join(errs, "; "))
}

func lookupOne(ctx context.Context, url string, dial DialFunc, needLoc bool) (*Info, error) {
	host := url
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, "/?"); i >= 0 {
		host = host[:i]
	}
	tr := &http.Transport{
		DialContext:         func(ctx context.Context, _, addr string) (net.Conn, error) { return dial(ctx, "tcp", addr) },
		TLSHandshakeTimeout: 8 * time.Second,
		DisableKeepAlives:   true,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "mpvpn")
	// shorter per service, so the chain fits into the caller's deadline
	resp, err := (&http.Client{Transport: tr, Timeout: 6 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", host, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", host, err)
	}
	if !needLoc {
		i, err := parseIP(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", host, err)
		}
		return i, nil
	}
	i, err := parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", host, err)
	}
	return i, nil
}

// parse understands ipinfo.io ("loc":"lat,lon", "country":"DE", "org"),
// ipapi.co ("latitude"/"longitude", "country":"DE", "org") and ifconfig.co
// ("latitude"/"longitude", "country_iso", "region_name", "asn_org").
func parse(b []byte) (*Info, error) {
	var r struct {
		IP         string   `json:"ip"`
		City       string   `json:"city"`
		Region     string   `json:"region"`
		RegionName string   `json:"region_name"`
		Country    string   `json:"country"`
		CountryISO string   `json:"country_iso"`
		Org        string   `json:"org"`
		ASNOrg     string   `json:"asn_org"`
		Loc        string   `json:"loc"`
		Lat        *float64 `json:"latitude"`
		Lon        *float64 `json:"longitude"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if r.IP == "" {
		return nil, errors.New("geo lookup: no IP in answer")
	}
	var lat, lon float64
	switch {
	case r.Loc != "":
		la, lo, ok := strings.Cut(r.Loc, ",")
		var err1, err2 error
		lat, err1 = strconv.ParseFloat(strings.TrimSpace(la), 64)
		lon, err2 = strconv.ParseFloat(strings.TrimSpace(lo), 64)
		if !ok || err1 != nil || err2 != nil {
			return nil, errors.New("geo lookup: bad location")
		}
	case r.Lat != nil && r.Lon != nil:
		lat, lon = *r.Lat, *r.Lon
	default:
		return nil, errors.New("geo lookup: no location in answer")
	}
	if lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return nil, errors.New("geo lookup: bad location")
	}
	if r.CountryISO != "" && len(r.CountryISO) == 2 {
		r.Country = r.CountryISO // ifconfig.co: "country" is the name
	}
	if r.Region == "" {
		r.Region = r.RegionName
	}
	if r.Org == "" {
		r.Org = r.ASNOrg
	}
	return &Info{IP: clip(r.IP), City: clip(r.City), Region: clip(r.Region), Country: clip(r.Country), Org: clip(r.Org),
		Lat: lat, Lon: lon, At: time.Now().UTC().Format(time.RFC3339)}, nil
}

// parseIP reads an IP-only answer ({"ip":"…"}).
func parseIP(b []byte) (*Info, error) {
	var r struct {
		IP string `json:"ip"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if net.ParseIP(r.IP) == nil {
		return nil, errors.New("no IP in answer")
	}
	return &Info{IP: r.IP, At: time.Now().UTC().Format(time.RFC3339)}, nil
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80]
	}
	return s
}
