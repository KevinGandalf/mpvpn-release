package web

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/auth"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

const testWGQuick = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.250.0.2/32\n[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n"

func testAdmin(t *testing.T) *AdminServer {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMasterKey(make([]byte, 32))
	t.Cleanup(func() { db.Close() })
	return &AdminServer{store: db}
}

func call(t *testing.T, h http.HandlerFunc, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	h(rr, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rr
}

// "Edit" in the UI sends only the weight. That must not wipe the rest.
func TestUplinkPartialUpdateKeepsFields(t *testing.T) {
	s := testAdmin(t)
	body, _ := json.Marshal(map[string]any{"name": "mullvad-fra", "conf": testWGQuick, "weight": 100, "enabled": true})
	if rr := call(t, s.handleUplinks, http.MethodPost, "/api/uplinks", string(body)); rr.Code != 200 {
		t.Fatalf("create: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleUplinkByID, http.MethodPut, "/api/uplinks/1", `{"weight":25}`); rr.Code != 200 {
		t.Fatalf("update: %d %s", rr.Code, rr.Body)
	}
	u, err := s.store.GetUplink(1)
	if err != nil {
		t.Fatal(err)
	}
	if u.Name != "mullvad-fra" || u.LocalIP != "10.250.0.2" || !u.Enabled || u.Weight != 25 || u.Conf == "" {
		t.Fatalf("partial update damaged the row: name=%q ip=%q enabled=%v weight=%d conf=%d bytes",
			u.Name, u.LocalIP, u.Enabled, u.Weight, len(u.Conf))
	}
}

func TestUplinkNameRejectsHTML(t *testing.T) {
	s := testAdmin(t)
	body, _ := json.Marshal(map[string]any{"name": "<img src=x onerror=alert(1)>", "conf": testWGQuick, "weight": 1})
	if rr := call(t, s.handleUplinks, http.MethodPost, "/api/uplinks", string(body)); rr.Code != http.StatusBadRequest {
		t.Fatalf("HTML in uplink name accepted: %d", rr.Code)
	}
	if rr := call(t, s.handleLists, http.MethodPost, "/api/lists", `{"name":"<b>x</b>","uplink_name":"a"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("HTML in list name accepted: %d", rr.Code)
	}
}

func TestEmptyListsAreArrays(t *testing.T) {
	s := testAdmin(t)
	for _, c := range []struct {
		h    http.HandlerFunc
		path string
	}{{s.handleRules, "/api/rules"}, {s.handleUplinks, "/api/uplinks"}, {s.handleLists, "/api/lists"}} {
		rr := call(t, c.h, http.MethodGet, c.path, "")
		if got := strings.TrimSpace(rr.Body.String()); got != "[]" {
			t.Errorf("%s with no rows = %q, want []", c.path, got)
		}
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, k := range []string{"X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy"} {
		if rr.Header().Get(k) == "" {
			t.Errorf("missing %s", k)
		}
	}
	if !strings.Contains(rr.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Error("CSP must forbid framing")
	}
}

func TestStatusShowsLiveStrategy(t *testing.T) {
	s := &AdminServer{strategy: "wrr", strategyName: func() string { return "failover" }}
	if got := s.currentStrategy(); got != "failover" {
		t.Fatalf("status strategy = %q, want the live one", got)
	}
}

func setupAdmin(t *testing.T) *AdminServer {
	t.Helper()
	s := testAdmin(t)
	s.auth = auth.New(s.store)
	s.setupPIN.Store("ABCD2345")
	return s
}

// Without the console PIN nobody on the LAN can claim the admin account.
func TestSetupNeedsPIN(t *testing.T) {
	s := setupAdmin(t)
	for _, body := range []string{`{"password":"supersecret1"}`, `{"password":"supersecret1","pin":"WRONG123"}`} {
		if rr := call(t, s.handleSetup, http.MethodPost, "/api/auth/setup", body); rr.Code != http.StatusForbidden {
			t.Fatalf("%s: %d", body, rr.Code)
		}
	}
	if s.auth.HasPassword() {
		t.Fatal("password set without PIN")
	}
	if rr := call(t, s.handleSetup, http.MethodPost, "/api/auth/setup", `{"password":"supersecret1","pin":"abcd2345"}`); rr.Code != 200 {
		t.Fatalf("correct PIN (any case): %d %s", rr.Code, rr.Body)
	}
	if !s.auth.HasPassword() {
		t.Fatal("password not set")
	}
	if rr := call(t, s.handleSetup, http.MethodPost, "/api/auth/setup", `{"password":"other-secret2","pin":"ABCD2345"}`); rr.Code != http.StatusConflict {
		t.Fatalf("second setup: %d", rr.Code)
	}
}

func TestSetupPINLockout(t *testing.T) {
	s := setupAdmin(t)
	for i := 0; i < 5; i++ {
		call(t, s.handleSetup, http.MethodPost, "/api/auth/setup", `{"password":"supersecret1","pin":"WRONG123"}`)
	}
	if rr := call(t, s.handleSetup, http.MethodPost, "/api/auth/setup", `{"password":"supersecret1","pin":"ABCD2345"}`); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("guessing PINs must lock the address: %d", rr.Code)
	}
}

func TestSetupPINAlphabet(t *testing.T) {
	for i := 0; i < 50; i++ {
		p := newSetupPIN()
		if len(p) != 8 || strings.ContainsAny(p, "01OIL") {
			t.Fatalf("bad PIN %q", p)
		}
	}
}

func TestSetupPageRedirectsOnceConfigured(t *testing.T) {
	s := setupAdmin(t)
	if rr := call(t, s.handleSetupPage, http.MethodGet, "/setup", ""); rr.Code != 200 {
		t.Fatalf("no password yet: %d", rr.Code)
	}
	if err := s.auth.SetPassword("supersecret1"); err != nil {
		t.Fatal(err)
	}
	if rr := call(t, s.handleSetupPage, http.MethodGet, "/setup", ""); rr.Code != http.StatusFound {
		t.Fatalf("configured: %d, want redirect", rr.Code)
	}
}

// Editing shows the whole config; the key is masked and kept on save.
func TestUplinkConfMaskedAndKept(t *testing.T) {
	s := testAdmin(t)
	body, _ := json.Marshal(map[string]any{"name": "mullvad-fra", "conf": testWGQuick, "weight": 100, "enabled": true})
	call(t, s.handleUplinks, http.MethodPost, "/api/uplinks", string(body))
	rr := call(t, s.handleUplinkByID, http.MethodGet, "/api/uplinks/1?conf=1", "")
	var u store.UplinkRow
	json.Unmarshal(rr.Body.Bytes(), &u)
	if strings.Contains(u.Conf, "AAAAAAAA") || !strings.Contains(u.Conf, keyMask) || !strings.Contains(u.Conf, "Endpoint = 192.0.2.1:51820") {
		t.Fatalf("masked conf:\n%s", u.Conf)
	}
	edited := strings.Replace(u.Conf, "192.0.2.1:51820", "192.0.2.9:51820", 1)
	b, _ := json.Marshal(map[string]any{"conf": edited})
	if rr := call(t, s.handleUplinkByID, http.MethodPut, "/api/uplinks/1", string(b)); rr.Code != 200 {
		t.Fatalf("put: %d %s", rr.Code, rr.Body)
	}
	got, _ := s.store.GetUplink(1)
	if !strings.Contains(got.Conf, "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") || !strings.Contains(got.Conf, "192.0.2.9") || strings.Contains(got.Conf, keyMask) {
		t.Fatalf("stored:\n%s", got.Conf)
	}
}

// A port change from the UI: the new port answers, the old one closes after
// the request that made the change had time to finish.
func TestAdminRebind(t *testing.T) {
	free := func() string {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		a := l.Addr().String()
		l.Close()
		return a
	}
	s := &AdminServer{srv: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })}}
	a1, a2 := free(), free()
	if err := s.listen(a1); err != nil {
		t.Fatal(err)
	}
	defer s.srv.Close()
	get := func(a string) error {
		// a new connection each time: a kept one outlives the closed port
		c := http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := c.Get("http://" + a + "/")
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := s.Rebind(a2); err != nil {
		t.Fatal(err)
	}
	if get(a2) != nil || get(a1) != nil {
		t.Fatal("both ports must answer right after the change")
	}
	time.Sleep(2300 * time.Millisecond)
	if get(a1) == nil {
		t.Fatal("old port still open")
	}
	if err := s.Rebind("256.0.0.1:1"); err == nil {
		t.Fatal("bad address accepted")
	}
	if get(a2) != nil {
		t.Fatal("failed rebind broke the running listener")
	}
}
