package web

import (
	_ "embed"
	"net/http"

	"github.com/KevinGandalf/mpvpn-Full/internal/geo"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// worldJSON is the land outline for the map (see assets/README).
//
//go:embed assets/world.json
var worldJSON []byte

func (s *AdminServer) handleWorld(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(worldJSON)
}

type mapPath struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"` // "uplink" or "direct"
	Healthy  bool      `json:"healthy"`
	Active   int64     `json:"active"`
	Requests uint64    `json:"requests"`
	BytesIn  uint64    `json:"bytes_in"`
	BytesOut uint64    `json:"bytes_out"`
	RTTMs    int64     `json:"rtt_ms"`
	Weight   int       `json:"weight"`
	Geo      *geo.Info `json:"geo,omitempty"`
	GeoErr   string    `json:"geo_error,omitempty"`
}

type mapWAN struct {
	Device  string    `json:"device"`
	Gateway string    `json:"gateway,omitempty"`
	RxBytes uint64    `json:"rx_bytes"`
	TxBytes uint64    `json:"tx_bytes"`
	DNS     []string  `json:"dns"`
	Geo     *geo.Info `json:"geo,omitempty"`
	GeoErr  string    `json:"geo_error,omitempty"`
}

// handleMap: GET /api/map – where traffic leaves (uplink exits and the WAN)
// with live counters; the UI polls it and animates the rates.
func (s *AdminServer) handleMap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	out := struct {
		Home    *mapWAN   `json:"home"`
		Paths   []mapPath `json:"paths"`
		Enabled bool      `json:"geo_enabled"`
	}{Paths: []mapPath{}, Enabled: s.geo != nil}
	for _, u := range s.liveUplinks() {
		req, in, o, a := u.Metrics().Snapshot()
		p := mapPath{Name: u.Name(), Kind: "uplink", Healthy: u.Healthy(), Active: a, Requests: req,
			BytesIn: in, BytesOut: o, RTTMs: u.RTT().Milliseconds(), Weight: u.Weight()}
		if s.geo != nil {
			var dial geo.DialFunc
			if u.Healthy() {
				dial = u.DialContext
			}
			p.Geo, p.GeoErr = s.geo.Get("uplink:"+u.Name(), dial)
		}
		out.Paths = append(out.Paths, p)
	}
	if s.direct != nil {
		req, in, o, a := s.direct.Metrics().Snapshot()
		p := mapPath{Name: uplink.DirectName, Kind: "direct", Healthy: true, Active: a, Requests: req, BytesIn: in, BytesOut: o}
		dev, gw := s.direct.Device()
		h := &mapWAN{Device: dev, DNS: s.direct.DNSServers()}
		if gw.IsValid() {
			h.Gateway = gw.String()
		}
		h.RxBytes, h.TxBytes = uplink.DeviceCounters(dev)
		if h.DNS == nil {
			h.DNS = []string{}
		}
		if s.geo != nil {
			h.Geo, h.GeoErr = s.geo.Get("wan", s.direct.DialContext)
			p.Geo = h.Geo
		}
		out.Home = h
		out.Paths = append(out.Paths, p)
	}
	jsonOK(w, out)
}
