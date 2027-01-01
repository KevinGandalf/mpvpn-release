package web

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"net/http"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/brand"
	"github.com/KevinGandalf/mpvpn-Full/internal/dns"
	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

type Server struct {
	uplinks  *uplink.Set
	global   *metrics.Counter
	strategy string
	// StrategyName, when set, reports the strategy in effect (live-apply).
	StrategyName func() string
	token        string
	srv          *http.Server
	dnsHandler   *dns.Handler
}

func New(ups *uplink.Set, global *metrics.Counter, strategy string, dnsHandler *dns.Handler, token string) *Server {
	return &Server{uplinks: ups, global: global, strategy: strategy, dnsHandler: dnsHandler, token: token}
}

func (s *Server) Start(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/logo.png", brand.LogoHandler())
	mux.HandleFunc("/", s.requireToken(s.handleIndex))
	mux.HandleFunc("/api/status", s.requireToken(s.handleAPI))
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/metrics", s.requireToken(s.handleMetrics))

	s.srv = &http.Server{
		Addr:         addr,
		Handler:      securityHeaders(mux),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	return s.srv.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.srv == nil {
		return nil
	}
	return s.srv.Shutdown(ctx)
}

func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.token == "" {
			next(w, r)
			return
		}
		if sameSecret(bearer(r), s.token) || sameSecret(r.URL.Query().Get("token"), s.token) {
			next(w, r)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}
}

func sameSecret(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}

func (s *Server) snapshotUplinks() []uplink.Uplink {
	if s.uplinks == nil {
		return nil
	}
	return s.uplinks.Snapshot()
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	var uplinkInfos []metrics.UplinkInfo
	for _, u := range s.snapshotUplinks() {
		uplinkInfos = append(uplinkInfos, metrics.UplinkInfo{
			Name:    u.Name(),
			Healthy: u.Healthy(),
			Active:  u.Active(),
			RTT:     u.RTT(),
			Weight:  u.Weight(),
			Counter: u.Metrics(),
		})
	}

	dnsCache := 0
	if s.dnsHandler != nil {
		dnsCache = s.dnsHandler.CacheSize()
	}

	metrics.WritePrometheus(w, s.global, uplinkInfos, dnsCache)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ups := s.snapshotUplinks()
	healthy := 0
	for _, u := range ups {
		if u.Healthy() {
			healthy++
		}
	}
	status := "ok"
	code := http.StatusOK
	if healthy == 0 {
		status = "degraded"
		code = http.StatusServiceUnavailable
	}
	if stack.Panicked() {
		status, code = "panic", http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status":        status,
		"healthy_count": healthy,
		"total_count":   len(ups),
	})
}

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request) {
	type UplinkStatus struct {
		Name     string `json:"name"`
		Healthy  bool   `json:"healthy"`
		Active   int64  `json:"active"`
		Requests uint64 `json:"requests"`
		BytesIn  uint64 `json:"bytes_in"`
		BytesOut uint64 `json:"bytes_out"`
		RTTMs    int64  `json:"rtt_ms"`
		Weight   int    `json:"weight"`
	}
	type Status struct {
		Strategy string         `json:"strategy"`
		Active   int64          `json:"active"`
		Requests uint64         `json:"requests"`
		BytesIn  uint64         `json:"bytes_in"`
		BytesOut uint64         `json:"bytes_out"`
		DNSCache int            `json:"dns_cache_size"`
		Uplinks  []UplinkStatus `json:"uplinks"`
	}

	req, in, out, active := s.global.Snapshot()
	dnsCache := 0
	if s.dnsHandler != nil {
		dnsCache = s.dnsHandler.CacheSize()
	}
	st := Status{
		Strategy: s.currentStrategy(),
		Active:   active,
		Requests: req,
		BytesIn:  in,
		BytesOut: out,
		DNSCache: dnsCache,
	}
	for _, u := range s.snapshotUplinks() {
		ur, ui, uo, ua := u.Metrics().Snapshot()
		st.Uplinks = append(st.Uplinks, UplinkStatus{
			Name:     u.Name(),
			Healthy:  u.Healthy(),
			Active:   ua,
			Requests: ur,
			BytesIn:  ui,
			BytesOut: uo,
			RTTMs:    u.RTT().Milliseconds(),
			Weight:   u.Weight(),
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(st)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, indexHTML)
}

const indexHTML = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MPVPN Status</title>
<style>
:root{--bg:#0f172a;--card:#1e293b;--text:#e2e8f0;--muted:#94a3b8;--border:#334155;--accent:#38bdf8;--green:#22c55e;--red:#ef4444}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,sans-serif;background:var(--bg);color:var(--text);padding:1rem;line-height:1.5}
h1{font-size:1.5rem;color:var(--accent)}
.top{display:flex;align-items:center;justify-content:space-between;margin-bottom:1rem;gap:1rem}
.brand{display:flex;align-items:center;gap:.7rem}
.brand img{height:40px;width:auto}
.langsw{display:flex;gap:4px}
.langsw button{background:#334155;color:var(--text);border:0;border-radius:6px;padding:.25rem .55rem;font-weight:700;cursor:pointer;font-size:.75rem}
.langsw button.on{background:var(--accent);color:#0f172a}
.grid{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(280px,1fr))}
.card{background:var(--card);border-radius:12px;padding:1.25rem;border:1px solid var(--border)}
.card h2{font-size:1.1rem;margin-bottom:.75rem;color:var(--accent)}
.stat{display:flex;justify-content:space-between;margin:.35rem 0;font-size:.95rem}
.stat span:last-child{font-weight:600}
.badge{display:inline-block;padding:.15rem .5rem;border-radius:999px;font-size:.75rem;font-weight:600}
.ok{background:#14532d;color:var(--green)}
.bad{background:#450a0a;color:var(--red)}
.muted{color:var(--muted);font-size:.85rem}
</style>
</head>
<body>
<div class="top"><div class="brand"><img src="/logo.png" alt="MPVPN"><h1>MPVPN</h1></div><div class="langsw" id="langbar"></div></div>
<div id="content" class="muted"></div>
<script>
function lang(){return localStorage.getItem('mpvpn-lang')||((navigator.language||'').toLowerCase().startsWith('de')?'de':'en')}
function setLang(l){localStorage.setItem('mpvpn-lang',l);location.reload()}
const I18N={
 de:{load:'Lade Status…',total:'Gesamt',strategy:'Strategie',active:'Aktive Connections',req:'Anfragen',tin:'Traffic In',tout:'Traffic Out',dns:'DNS-Cache',weight:'Gewicht',activeU:'Aktive',reqU:'Anfragen',up:'Aktualisiert',err:'Fehler beim Laden',entries:'Eintr.'},
 en:{load:'Loading status…',total:'Total',strategy:'Strategy',active:'Active connections',req:'Requests',tin:'Traffic in',tout:'Traffic out',dns:'DNS cache',weight:'Weight',activeU:'Active',reqU:'Requests',up:'Updated',err:'Failed to load',entries:'entries'}
};
function t(k){return (I18N[lang()]||I18N.en)[k]}
document.documentElement.lang=lang();
const L=lang();
document.getElementById('langbar').innerHTML='<button class="'+(L==='de'?'on':'')+'" onclick="setLang(\'de\')">DE</button><button class="'+(L==='en'?'on':'')+'" onclick="setLang(\'en\')">EN</button>';
document.getElementById('content').textContent=t('load');
function esc(v){return String(v==null?'':v).replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';')}
async function refresh() {
  try {
    const q = new URLSearchParams(location.search).get('token');
    const url = q ? '/api/status?token=' + encodeURIComponent(q) : '/api/status';
    const r = await fetch(url);
    const d = await r.json();
    let html = '<div class="card" style="margin-bottom:1rem"><h2>'+t('total')+'</h2>';
    html += '<div class="stat"><span>'+t('strategy')+'</span><span>' + esc(d.strategy) + '</span></div>';
    html += '<div class="stat"><span>'+t('active')+'</span><span>' + d.active + '</span></div>';
    html += '<div class="stat"><span>'+t('req')+'</span><span>' + d.requests + '</span></div>';
    html += '<div class="stat"><span>'+t('tin')+'</span><span>' + formatBytes(d.bytes_in) + '</span></div>';
    html += '<div class="stat"><span>'+t('tout')+'</span><span>' + formatBytes(d.bytes_out) + '</span></div>';
    html += '<div class="stat"><span>'+t('dns')+'</span><span>' + d.dns_cache_size + ' '+t('entries')+'</span></div></div>';
    html += '<div class="grid">';
    for (const u of d.uplinks||[]) {
      html += '<div class="card"><h2>' + esc(u.name) + ' <span class="badge ' + (u.healthy ? 'ok' : 'bad') + '">' + (u.healthy ? 'UP' : 'DOWN') + '</span></h2>';
      html += '<div class="stat"><span>'+t('weight')+'</span><span>' + u.weight + '</span></div>';
      html += '<div class="stat"><span>RTT</span><span>' + u.rtt_ms + ' ms</span></div>';
      html += '<div class="stat"><span>'+t('activeU')+'</span><span>' + u.active + '</span></div>';
      html += '<div class="stat"><span>'+t('reqU')+'</span><span>' + u.requests + '</span></div>';
      html += '<div class="stat"><span>In</span><span>' + formatBytes(u.bytes_in) + '</span></div>';
      html += '<div class="stat"><span>Out</span><span>' + formatBytes(u.bytes_out) + '</span></div></div>';
    }
    html += '</div><p class="muted" style="margin-top:1rem">'+t('up')+': ' + new Date().toLocaleTimeString() + '</p>';
    document.getElementById('content').innerHTML = html;
  } catch(e) {
    document.getElementById('content').innerHTML = '<p style="color:var(--red)">'+t('err')+'</p>';
  }
}
function formatBytes(b) {
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b/1024).toFixed(1) + ' KB';
  if (b < 1073741824) return (b/1048576).toFixed(1) + ' MB';
  return (b/1073741824).toFixed(2) + ' GB';
}
refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>`

func (s *Server) currentStrategy() string {
	if s.StrategyName != nil {
		if n := s.StrategyName(); n != "" {
			return n
		}
	}
	return s.strategy
}
