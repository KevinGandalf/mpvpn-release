package web

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

func csrfProtect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			next.ServeHTTP(w, r)
			return
		}
		origin := r.Header.Get("Origin")
		if origin == "" {
			origin = r.Header.Get("Referer")
		}
		if origin == "" {
			http.Error(w, "csrf origin required", http.StatusForbidden)
			return
		}
		u, err := url.Parse(origin)
		if err != nil || !sameHost(u.Host, r.Host) {
			http.Error(w, "csrf origin mismatch", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func sameHost(a, b string) bool {
	ah, ap, errA := net.SplitHostPort(a)
	if errA != nil {
		ah, ap = a, ""
	}
	bh, bp, errB := net.SplitHostPort(b)
	if errB != nil {
		bh, bp = b, ""
	}
	if !strings.EqualFold(ah, bh) {
		return false
	}
	if ap == "" || bp == "" {
		return true
	}
	return ap == bp
}
