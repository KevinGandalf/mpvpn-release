package web

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/geo"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// Leak self-test: the kill switch and capture rules should force every byte and
// every DNS query through a tunnel. This endpoint checks it from the outside in:
// it fetches the public IP seen over each uplink and over the direct WAN, and
// an uplink leaks if its exit IP equals the WAN IP (traffic left untunnelled).
// If no service tells the exit IP (every geo service rate-limited, as happens
// on shared VPN exit IPs) the result is "unknown" – not proven safe, but no
// sign of a leak either: the request did go out through the tunnel and got an
// answer or an error from the far side.

type leakPath struct {
	Name    string `json:"name"`
	Healthy bool   `json:"healthy"`
	ExitIP  string `json:"exit_ip,omitempty"`
	ExitGeo string `json:"exit_geo,omitempty"`
	Leak    bool   `json:"leak"`
	Unknown bool   `json:"unknown,omitempty"` // exit IP could not be determined
	Reason  string `json:"reason,omitempty"`
}

type leakResult struct {
	WANIP      string     `json:"wan_ip,omitempty"`
	WANErr     string     `json:"wan_error,omitempty"`
	TunnelDNS  string     `json:"tunnel_dns,omitempty"`
	KillSwitch bool       `json:"kill_switch"`
	Paths      []leakPath `json:"paths"`
	OK         bool       `json:"ok"`                // no leaks found, every exit IP and the WAN IP known
	Unknown    int        `json:"unknown,omitempty"` // uplinks whose exit IP could not be determined
}

// GET /api/leaktest
func (s *AdminServer) handleLeakTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	res := leakResult{Paths: []leakPath{}, KillSwitch: s.running != nil && s.running.TUN.KillSwitchOn()}
	if s.dnsHandler != nil {
		res.TunnelDNS = s.dnsHandler.TunnelDNS()
	}

	// WAN public IP (the ISP IP that must never appear on an uplink).
	if s.direct != nil {
		if info, err := geo.ExitIP(ctx, s.direct.DialContext); err == nil {
			res.WANIP = info.IP
		} else {
			res.WANErr = err.Error()
		}
	}

	ups := s.liveUplinks()
	res.Paths = make([]leakPath, len(ups))
	var wg sync.WaitGroup
	for i, u := range ups {
		wg.Add(1)
		go func(i int, u uplink.Uplink) {
			defer wg.Done()
			res.Paths[i] = s.checkUplinkLeak(ctx, u, res.WANIP)
		}(i, u)
	}
	wg.Wait()

	res.OK = res.WANIP != ""
	for _, p := range res.Paths {
		if p.Leak {
			res.OK = false
		}
		if p.Unknown {
			res.Unknown++
			res.OK = false
		}
	}
	jsonOK(w, res)
}

func (s *AdminServer) checkUplinkLeak(ctx context.Context, u uplink.Uplink, wanIP string) leakPath {
	p := leakPath{Name: u.Name(), Healthy: u.Healthy()}
	if !u.Healthy() {
		p.Leak, p.Reason = false, "uplink down – not carrying traffic"
		return p
	}
	info, err := leakLookup(ctx, u.DialContext)
	if err != nil {
		p.Unknown, p.Reason = true, "exit IP not determined (every IP service refused or failed): "+err.Error()
		return p
	}
	p.ExitIP = info.IP
	p.ExitGeo = geoLabel(info)
	switch {
	case wanIP != "" && info.IP == wanIP:
		p.Leak, p.Reason = true, "exit IP equals the WAN IP – traffic is NOT going through the tunnel"
	default:
		p.Leak = false
	}
	return p
}

// leakLookup is geo.ExitIP (a variable for tests).
var leakLookup = geo.ExitIP

func geoLabel(i *geo.Info) string {
	if i == nil {
		return ""
	}
	parts := make([]string, 0, 3)
	for _, s := range []string{i.City, i.Country, i.Org} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	out := ""
	for n, s := range parts {
		if n > 0 {
			out += ", "
		}
		out += s
	}
	return out
}
