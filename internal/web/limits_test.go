package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A huge request body must be cut off, not buffered: one unauthenticated
// 200 MiB login used to push the heap to ~785 MiB (OOM kill).
func TestLimitBodyCutsOversizedLogin(t *testing.T) {
	var got int64
	var decErr error
	h := limitBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Password string }
		decErr = json.NewDecoder(r.Body).Decode(&req)
		got = int64(len(req.Password))
	}))
	big := `{"password":"` + strings.Repeat("A", 1<<20) + `"}`
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(big)))
	if decErr == nil || got > maxBodyAuth {
		t.Fatalf("oversized login body accepted (decoded %d bytes, err=%v)", got, decErr)
	}
	// normal requests pass
	h2 := limitBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, decErr = io.ReadAll(r.Body)
	}))
	h2.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{"domain":"*.x.org"}`)))
	if decErr != nil {
		t.Fatalf("normal body rejected: %v", decErr)
	}
}
