package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/metrics"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

func TestRequireToken(t *testing.T) {
	s := New(&uplink.Set{}, &metrics.Counter{}, "sticky", nil, "secret")
	h := s.requireToken(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	rr := httptest.NewRecorder()
	h(rr, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", rr.Code)
	}

	rr = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.Header.Set("Authorization", "Bearer secret")
	h(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("bearer: %d", rr.Code)
	}
}

func TestCSRFRejectsCrossOrigin(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	h := csrfProtect(ok)

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/uplinks", nil)
	req.Host = "vpn.example"
	req.Header.Set("Origin", "https://evil.example")
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("got %d", rr.Code)
	}

	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/uplinks", nil)
	req.Host = "vpn.example"
	req.Header.Set("Origin", "https://vpn.example")
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("same origin: %d", rr.Code)
	}
}
