package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
	"github.com/KevinGandalf/mpvpn-Full/internal/dns"
	"github.com/KevinGandalf/mpvpn-Full/internal/geo"
	"github.com/KevinGandalf/mpvpn-Full/internal/ipv6ra"
)

// Leaks past the box (docs/leak-schutz.md). /api/leaktest checks the tunnels
// from the box; these two look at the devices in the LAN:
//
//	GET  /leaktest                    test page, opened on the device itself (no login)
//	POST /api/leaktest/device         start: token and what to look up (no login)
//	POST /api/leaktest/device/result  what the browser saw → verdicts (no login)
//	GET  /api/leaktest/lan            routers that hand out IPv6, last device tests
//	POST /api/leaktest/ipv6           ask the routers now
//	PUT  /api/leaktest/ipv6           {"mac":…,"ignore":true} hide a known router
//
// The three without login tell a device only about itself; the WAN address is
// never part of an answer.

// IPv6Watch is implemented by ipv6ra.Watcher.
type IPv6Watch interface {
	Routers() ([]ipv6ra.Router, string)
	Ask() error
}

// leakPublicPaths need no login.
var leakPublicPaths = []string{"/leaktest", "/api/leaktest/device", "/api/leaktest/device/result"}

const (
	leakProbes     = 4 // DNS names per test
	leakDevicesMax = 256
	leakIgnoreKey  = "ipv6_router_ignore"
)

var (
	leakSTUN = []string{"stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478"}
	// addresses, not names: MPVPN's resolver gives out no IPv6 addresses
	leakIPv6 = []string{"https://[2606:4700:4700::1111]/", "https://[2001:4860:4860::8888]/"}
)

// Verdicts of one part of the device test.
const (
	leakOK      = "ok"
	leakBad     = "leak"
	leakPartial = "partial" // DNS: only some names arrived
	leakUnknown = "unknown"
	leakNone    = "none" // WebRTC: off, or no public address given away
)

type deviceLeak struct {
	IP     string    `json:"ip"`
	Host   string    `json:"host,omitempty"`
	At     time.Time `json:"at"`
	IPv6   string    `json:"ipv6"`
	DNS    string    `json:"dns"`
	WebRTC string    `json:"webrtc"`
	// Router: a router hands out IPv6 in the device's network.
	Router bool `json:"router"`
	// DNSVia: the names came from another address (a router that forwards).
	DNSVia string   `json:"dns_via,omitempty"`
	Public []string `json:"public,omitempty"` // addresses WebRTC gave away
	Local  []string `json:"local,omitempty"`
}

type leakState struct {
	mu      sync.Mutex
	devices map[string]deviceLeak
	wanMu   sync.Mutex
	wan     string
	wanAt   time.Time
}

// leakWAN finds the ISP address (a variable for tests).
var leakWAN = func(ctx context.Context, s *AdminServer) (string, error) {
	if s.direct == nil {
		return "", errors.New("no direct target")
	}
	info, err := geo.ExitIP(ctx, s.direct.DialContext)
	if err != nil {
		return "", err
	}
	return info.IP, nil
}

// wanIP asks at most once in ten minutes (a failure: once a minute).
func (s *AdminServer) wanIP() string {
	l := &s.leaks
	l.wanMu.Lock()
	defer l.wanMu.Unlock()
	keep := 10 * time.Minute
	if l.wan == "" {
		keep = time.Minute
	}
	if !l.wanAt.IsZero() && time.Since(l.wanAt) < keep {
		return l.wan
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ip, err := leakWAN(ctx, s)
	if err != nil {
		slog.Debug("leak test: WAN address not determined", "error", err)
	}
	l.wan, l.wanAt = ip, time.Now()
	return ip
}

func (s *AdminServer) handleLeakPage(w http.ResponseWriter, r *http.Request) {
	if s.ipv6 == nil {
		http.NotFound(w, r)
		return
	}
	// The page has to try addresses outside the box. (CSP cannot name an IPv6
	// address, so connect-src allows every https target.)
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, leakPageHTML)
}

func (s *AdminServer) handleLeakDeviceStart(w http.ResponseWriter, r *http.Request) {
	if s.ipv6 == nil || s.dnsHandler == nil {
		jsonError(w, "not available", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	token := hex.EncodeToString(b)
	s.dnsHandler.ExpectProbe(token)
	go s.wanIP() // known by the time the result comes in
	var names []string
	for i := range leakProbes {
		names = append(names, fmt.Sprintf("%c.%s.%s", 'a'+i, token, dns.ProbeDomain))
	}
	jsonOK(w, map[string]any{"token": token, "dns": names, "stun": leakSTUN, "ipv6": leakIPv6})
}

func (s *AdminServer) handleLeakDeviceResult(w http.ResponseWriter, r *http.Request) {
	if s.ipv6 == nil || s.dnsHandler == nil {
		jsonError(w, "not available", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Token  string   `json:"token"`
		IPv6   bool     `json:"ipv6"`   // an IPv6 address answered
		WebRTC bool     `json:"webrtc"` // the browser has WebRTC
		Addrs  []string `json:"addrs"`  // addresses of its ICE candidates
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil || len(req.Addrs) > 64 {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	seen, from, ok := s.dnsHandler.TakeProbe(req.Token)
	if !ok {
		jsonError(w, "test expired – start it again", http.StatusConflict)
		return
	}
	d := deviceLeak{IP: clientIP(r), At: time.Now()}
	client, _ := netip.ParseAddr(d.IP)
	client = client.Unmap()
	d.IP = client.String()
	switch {
	case seen >= leakProbes:
		d.DNS = leakOK
	case seen > 0:
		d.DNS = leakPartial
	default:
		d.DNS = leakBad
	}
	if from.IsValid() && from != client {
		d.DNSVia = from.String()
	}
	d.webRTC(req.WebRTC, req.Addrs, s.wanIP())
	if d.IPv6 = leakOK; req.IPv6 || slices.ContainsFunc(d.Public, isIPv6) {
		d.IPv6 = leakBad
	}
	d.Router = s.ipv6InNetworkOf(client)
	if !s.effective().Logging.NoLog {
		s.leaks.remember(d)
	}
	jsonOK(w, d)
}

func isIPv6(s string) bool { return strings.Contains(s, ":") }

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// webRTC judges the addresses a website would learn through WebRTC.
func (d *deviceLeak) webRTC(on bool, addrs []string, wan string) {
	d.WebRTC = leakNone
	if !on {
		return
	}
	isp, _ := netip.ParseAddr(wan)
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue // "….local": the browser hides the local address
		}
		a = a.Unmap().WithZone("")
		if !a.IsGlobalUnicast() || slices.Contains(d.Public, a.String()) || slices.Contains(d.Local, a.String()) {
			continue
		}
		if a.IsPrivate() || cgnat.Contains(a) {
			d.Local = append(d.Local, a.String())
			continue
		}
		d.Public = append(d.Public, a.String())
		switch {
		case a.Is6() || a == isp:
			d.WebRTC = leakBad
		case d.WebRTC == leakBad:
		case !isp.IsValid():
			d.WebRTC = leakUnknown
		default:
			d.WebRTC = leakOK
		}
	}
}

func (l *leakState) remember(d deviceLeak) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.devices == nil {
		l.devices = map[string]deviceLeak{}
	}
	if _, ok := l.devices[d.IP]; !ok && len(l.devices) >= leakDevicesMax {
		oldest := ""
		for k, v := range l.devices {
			if oldest == "" || v.At.Before(l.devices[oldest].At) {
				oldest = k
			}
		}
		delete(l.devices, oldest)
	}
	l.devices[d.IP] = d
}

// ipv6InNetworkOf: does a router hand out IPv6 in the network ip is in?
func (s *AdminServer) ipv6InNetworkOf(ip netip.Addr) bool {
	rs, _ := s.ipv6.Routers()
	for _, r := range rs {
		if n, err := dhcp.InterfaceNetwork(r.Iface); err == nil && n.Prefix.Contains(ip) {
			return true
		}
	}
	return false
}

type lanRouter struct {
	ipv6ra.Router
	Ignored bool `json:"ignored"`
}

func (s *AdminServer) ignoredRouters() []string {
	v, _ := s.store.GetSetting(leakIgnoreKey)
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' })
}

func (s *AdminServer) lanRouters() ([]lanRouter, string) {
	rs, werr := s.ipv6.Routers()
	ign := s.ignoredRouters()
	out := make([]lanRouter, 0, len(rs))
	for _, r := range rs {
		out = append(out, lanRouter{r, slices.Contains(ign, r.MAC)})
	}
	return out, werr
}

// ipv6Warnings counts the routers the dashboard warns about.
func (s *AdminServer) ipv6Warnings() int {
	if s.ipv6 == nil {
		return 0
	}
	n := 0
	rs, _ := s.lanRouters()
	for _, r := range rs {
		if !r.Ignored {
			n++
		}
	}
	return n
}

func (s *AdminServer) handleLeakLAN(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.writeLeakLAN(w)
}

func (s *AdminServer) writeLeakLAN(w http.ResponseWriter) {
	if s.ipv6 == nil {
		jsonOK(w, map[string]any{"available": false})
		return
	}
	hosts := map[string]string{}
	if s.network != nil && s.network.Tracker() != nil {
		for _, c := range s.network.Tracker().Status().Clients {
			hosts[c.IP] = c.Hostname
		}
	}
	devs := []deviceLeak{}
	s.leaks.mu.Lock()
	for _, d := range s.leaks.devices {
		d.Host = hosts[d.IP]
		devs = append(devs, d)
	}
	s.leaks.mu.Unlock()
	sort.Slice(devs, func(i, j int) bool { return devs[i].At.After(devs[j].At) })
	rs, werr := s.lanRouters()
	jsonOK(w, map[string]any{"available": true, "routers": rs, "error": werr, "devices": devs})
}

func (s *AdminServer) handleLeakIPv6(w http.ResponseWriter, r *http.Request) {
	if s.ipv6 == nil {
		jsonError(w, "not available", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodPost:
		if err := s.ipv6.Ask(); err != nil {
			jsonError(w, err.Error(), http.StatusConflict)
			return
		}
		select { // routers answer within half a second, some take longer
		case <-time.After(leakAskWait):
		case <-r.Context().Done():
			return
		}
	case http.MethodPut:
		var req struct {
			MAC    string `json:"mac"`
			Ignore bool   `json:"ignore"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		mac, err := dhcp.NormMAC(req.MAC)
		if err != nil {
			jsonError(w, "mac: not a MAC address", http.StatusBadRequest)
			return
		}
		list := slices.DeleteFunc(s.ignoredRouters(), func(m string) bool { return m == mac })
		if req.Ignore {
			list = append(list, mac)
		}
		if err := s.store.SetSetting(leakIgnoreKey, strings.Join(list, ",")); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = s.store.LogAudit("update", "ipv6_router", mac, fmt.Sprintf("IPv6 warning hidden: %v", req.Ignore))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.writeLeakLAN(w)
}

var leakAskWait = 4 * time.Second
