package web

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

const adminPw = "correct horse 42" // set by twoFAAdmin

func callPw(t *testing.T, h http.HandlerFunc, method, path, body, pw string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set(passwordHeader, base64.StdEncoding.EncodeToString([]byte(pw)))
	h(rr, r)
	return rr
}

// Whoever knows the password must not get unlimited 2FA codes by logging in
// again after every few wrong ones.
func TestTwoFactorPasswordDoesNotResetTries(t *testing.T) {
	s := twoFAAdmin(t)
	enrollTOTP(t, s)
	checked := 0
	for i := 0; i < 20; i++ {
		rr := call(t, s.handleLogin, http.MethodPost, "/api/auth/login", `{"password":"`+adminPw+`"}`)
		var lr struct{ Pending string }
		json.Unmarshal(rr.Body.Bytes(), &lr)
		if lr.Pending == "" {
			break
		}
		if rr := call(t, s.handle2FA, http.MethodPost, "/api/auth/2fa", fmt.Sprintf(`{"pending":"%s","code":"%06d"}`, lr.Pending, i)); rr.Code == http.StatusUnauthorized {
			checked++
		}
	}
	if checked != 5 {
		t.Fatalf("%d wrong codes were checked, want 5", checked)
	}
}

// A complete login forgets earlier typos.
func TestTwoFactorLoginClearsFailures(t *testing.T) {
	s := twoFAAdmin(t)
	secret := enrollTOTP(t, s)
	for round := 0; round < 2; round++ {
		for i := 0; i < 3; i++ {
			call(t, s.handleLogin, http.MethodPost, "/api/auth/login", `{"password":"wrong"}`)
		}
		rr := call(t, s.handleLogin, http.MethodPost, "/api/auth/login", `{"password":"`+adminPw+`"}`)
		var lr struct{ Pending string }
		json.Unmarshal(rr.Body.Bytes(), &lr)
		code := totpNow(t, secret, time.Now().Add(time.Duration(round)*30*time.Second))
		if rr := call(t, s.handle2FA, http.MethodPost, "/api/auth/2fa", `{"pending":"`+lr.Pending+`","code":"`+code+`"}`); rr.Code != 200 {
			t.Fatalf("round %d: %d %s", round, rr.Code, rr.Body)
		}
	}
}

// A session alone gets neither secrets nor the sign-in settings.
func TestSessionAloneIsNotEnough(t *testing.T) {
	s := twoFAAdmin(t)
	enrollTOTP(t, s)
	up := store.UplinkRow{Name: "fra", Conf: testWGQuick, LocalIP: "10.250.0.2", Weight: 100, Enabled: true}
	id, err := s.store.CreateUplink(&up)
	if err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("/api/uplinks/%d?conf=reveal", id)
	raw, _ := store.SnapshotJSON(&store.Snapshot{Settings: map[string]string{"strategy": "wrr", "admin_totp_enabled": "0", "admin_totp_secret": ""}})
	sealed, err := mpvcrypto.SealVault(raw, "a long passphrase 42")
	if err != nil {
		t.Fatal(err)
	}
	imp, _ := json.Marshal(map[string]string{"password": "a long passphrase 42", "vault": sealed})
	for _, c := range []struct {
		name   string
		h      http.HandlerFunc
		method string
		path   string
		body   string
	}{
		{"show key", s.handleUplinkByID, "GET", key, ""},
		{"vault export", s.handleVaultExport, "POST", "/api/vault/export", `{"password":"a long passphrase 42"}`},
		{"vault import", s.handleVaultImport, "POST", "/api/vault/import", string(imp)},
		{"backup", s.handleBackup, "POST", "/api/backup", `{"passphrase":"a long passphrase 42"}`},
		{"new TOTP", s.handleTOTPBegin, "POST", "/api/twofa/totp/begin", ""},
		{"new security key", s.handleWebAuthnRegBegin, "POST", "/api/twofa/webauthn/register/begin", ""},
	} {
		if rr := call(t, c.h, c.method, c.path, c.body); rr.Code != http.StatusForbidden || rr.Header().Get("X-Need-Password") == "" || strings.Contains(rr.Body.String(), "PrivateKey") {
			t.Errorf("%s without password: %d %s", c.name, rr.Code, rr.Body)
		}
		if rr := callPw(t, c.h, c.method, c.path, c.body, "wrong"); rr.Code != http.StatusForbidden {
			t.Errorf("%s with a wrong password: %d", c.name, rr.Code)
		}
		if rr := callPw(t, c.h, c.method, c.path, c.body, adminPw); rr.Code != 200 && c.name != "new security key" { // needs a host name
			t.Errorf("%s with the password: %d %s", c.name, rr.Code, rr.Body)
		}
	}
	if !s.twofa.Enabled() {
		t.Error("an import switched 2FA off")
	}
	if v, _ := s.store.GetSetting("strategy"); v != "wrr" {
		t.Errorf("import did not apply the settings: %q", v)
	}
}

// What runs programs as root or opens SSH needs the password; the rest not.
func TestRootSettingsNeedPassword(t *testing.T) {
	s := twoFAAdmin(t)
	s.apply = newLiveApply()
	if rr := call(t, s.handleSettings, "PUT", "/api/settings", `{"strategy":"wrr","ssh_user":"","rw_h3_masquerade":"https://example.org"}`); rr.Code != 200 {
		t.Fatalf("harmless settings: %d %s", rr.Code, rr.Body)
	}
	for _, b := range []string{`{"ssh_user":"bob"}`, `{"rw_h3_dns_hook":"/tmp/x"}`, `{"rw_h3_masquerade":"/etc"}`} {
		if rr := call(t, s.handleSettings, "PUT", "/api/settings", b); rr.Code != http.StatusForbidden {
			t.Errorf("%s without password: %d", b, rr.Code)
		}
		if rr := callPw(t, s.handleSettings, "PUT", "/api/settings", b, adminPw); rr.Code != 200 {
			t.Errorf("%s with password: %d %s", b, rr.Code, rr.Body)
		}
		if rr := call(t, s.handleSettings, "PUT", "/api/settings", b); rr.Code != 200 {
			t.Errorf("%s unchanged: %d %s", b, rr.Code, rr.Body)
		}
	}
	conf := func(start string) string {
		b, _ := json.Marshal(map[string]any{"name": "own", "weight": 1, "enabled": true, "conf": "[Client]\nPreset = custom\nMode = tun\nStart = " + start + "\n"})
		return string(b)
	}
	if rr := call(t, s.handleUplinks, "POST", "/api/uplinks", conf("/bin/id")); rr.Code != http.StatusForbidden {
		t.Fatalf("own client without password: %d %s", rr.Code, rr.Body)
	}
	rr := callPw(t, s.handleUplinks, "POST", "/api/uplinks", conf("/bin/id"), adminPw)
	var res struct{ ID int64 }
	json.Unmarshal(rr.Body.Bytes(), &res)
	if rr.Code != 200 {
		t.Fatalf("own client with password: %d %s", rr.Code, rr.Body)
	}
	p := fmt.Sprintf("/api/uplinks/%d", res.ID)
	if rr := call(t, s.handleUplinkByID, "PUT", p, `{"weight":5}`); rr.Code != 200 {
		t.Errorf("weight of an own client: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleUplinkByID, "PUT", p, conf("/bin/sh -c id")); rr.Code != http.StatusForbidden {
		t.Errorf("other program without password: %d", rr.Code)
	}
}

func TestImportRejectsMarkupNames(t *testing.T) {
	s := twoFAAdmin(t)
	if err := s.importSnapshot(&store.Snapshot{Uplinks: []store.UplinkRow{{Name: "<img src=x>", Conf: testWGQuick}}}); err == nil {
		t.Fatal("markup in an uplink name was imported")
	}
}
