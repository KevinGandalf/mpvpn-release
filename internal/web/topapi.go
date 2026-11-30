package web

import (
	"net/http"
	"strconv"

	"github.com/KevinGandalf/mpvpn-Full/internal/dns"
)

// GET /api/dns/top?n=25&q=netflix – the most asked sites and the way their
// queries went. DELETE resets the counts.
func (s *AdminServer) handleDNSTop(w http.ResponseWriter, r *http.Request) {
	if s.dnsHandler == nil || s.dnsHandler.Top() == nil {
		jsonOK(w, dns.TopReport{Domains: []dns.TopEntry{}})
		return
	}
	switch r.Method {
	case http.MethodGet:
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		if n <= 0 || n > 500 {
			n = 25
		}
		jsonOK(w, s.dnsHandler.Top().Report(n, r.URL.Query().Get("q")))
	case http.MethodDelete:
		s.dnsHandler.Top().Reset()
		_ = s.store.LogAudit("reset", "dns_top", "", "")
		jsonOK(w, map[string]string{"status": "reset"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
