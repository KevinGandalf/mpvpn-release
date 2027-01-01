package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/auth"
)

func twoFAAdmin(t *testing.T) *AdminServer {
	s := testAdmin(t)
	s.auth = auth.New(s.store)
	if err := s.auth.SetPassword("correct horse 42"); err != nil {
		t.Fatal(err)
	}
	s.twofa = auth.NewTwoFactor(s.store, "MPVPN")
	return s
}

func totpNow(t *testing.T, secret string, at time.Time) string {
	c, err := auth.TOTPCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Login with TOTP: password alone gives no session; a wrong code fails, the
// right code completes the login once; replaying it is refused; removing
// TOTP needs the password; an unfinished re-enrollment keeps the old TOTP.
func enrollTOTP(t *testing.T, s *AdminServer) string {
	rr := callPw(t, s.handleTOTPBegin, http.MethodPost, "/api/twofa/totp/begin", "", adminPw)
	var enr struct{ Secret string }
	json.Unmarshal(rr.Body.Bytes(), &enr)
	if rr.Code != 200 || enr.Secret == "" {
		t.Fatalf("begin: %d %s", rr.Code, rr.Body)
	}
	if s.twofa.Enabled() {
		t.Fatal("2FA must not be active before it is confirmed")
	}
	if rr := call(t, s.handleTOTPConfirm, http.MethodPost, "/api/twofa/totp/confirm", `{"code":"000000"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("wrong confirm code accepted: %d", rr.Code)
	}
	code := totpNow(t, enr.Secret, time.Now().Add(-30*time.Second)) // previous step: keep the current one for the login
	if rr := call(t, s.handleTOTPConfirm, http.MethodPost, "/api/twofa/totp/confirm", `{"code":"`+code+`"}`); rr.Code != 200 {
		t.Fatalf("confirm: %d %s", rr.Code, rr.Body)
	}
	return enr.Secret
}

func TestTwoFactorTOTPLogin(t *testing.T) {
	s := twoFAAdmin(t)
	enr := struct{ Secret string }{enrollTOTP(t, s)}
	rr := call(t, s.handleLogin, http.MethodPost, "/api/auth/login", `{"password":"correct horse 42"}`)
	var lr struct{ Status, Pending string }
	json.Unmarshal(rr.Body.Bytes(), &lr)
	if lr.Status != "2fa" || lr.Pending == "" || strings.Contains(rr.Header().Get("Set-Cookie"), "session") {
		t.Fatalf("password alone must not log in: %s %v", rr.Body, rr.Header())
	}
	if rr := call(t, s.handle2FA, http.MethodPost, "/api/auth/2fa", `{"pending":"`+lr.Pending+`","code":"123456"}`); rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", rr.Code)
	}
	good := totpNow(t, enr.Secret, time.Now())
	rr = call(t, s.handle2FA, http.MethodPost, "/api/auth/2fa", `{"pending":"`+lr.Pending+`","code":"`+good+`"}`)
	if rr.Code != 200 || rr.Header().Get("Set-Cookie") == "" {
		t.Fatalf("right code: %d %s", rr.Code, rr.Body)
	}
	// the same code again (new pending login): refused as replay
	rr = call(t, s.handleLogin, http.MethodPost, "/api/auth/login", `{"password":"correct horse 42"}`)
	json.Unmarshal(rr.Body.Bytes(), &lr)
	if rr := call(t, s.handle2FA, http.MethodPost, "/api/auth/2fa", `{"pending":"`+lr.Pending+`","code":"`+good+`"}`); rr.Code != http.StatusUnauthorized {
		t.Fatalf("replayed code accepted: %d", rr.Code)
	}
	// re-enrollment that is never confirmed keeps TOTP on
	callPw(t, s.handleTOTPBegin, http.MethodPost, "/api/twofa/totp/begin", "", adminPw)
	if !s.twofa.Enabled() {
		t.Fatal("starting a new TOTP setup switched 2FA off")
	}
	// removal needs the password
	if rr := call(t, s.handleTOTPDisable, http.MethodPost, "/api/twofa/totp/disable", `{}`); rr.Code != http.StatusForbidden || !s.twofa.Enabled() {
		t.Fatalf("TOTP removed without password: %d", rr.Code)
	}
	if rr := call(t, s.handleTOTPDisable, http.MethodPost, "/api/twofa/totp/disable", `{"password":"correct horse 42"}`); rr.Code != 200 || s.twofa.Enabled() {
		t.Fatalf("disable with password: %d %s", rr.Code, rr.Body)
	}
}

// A pending login dies after maxCodeTries wrong codes (and the client is
// throttled by the normal login lockout).
func TestTwoFactorTriesLimit(t *testing.T) {
	s := twoFAAdmin(t)
	secret := enrollTOTP(t, s)
	rr := call(t, s.handleLogin, http.MethodPost, "/api/auth/login", `{"password":"correct horse 42"}`)
	var lr struct{ Status, Pending string }
	json.Unmarshal(rr.Body.Bytes(), &lr)
	enr := struct{ Secret string }{secret}
	// a pending login dies after maxCodeTries wrong codes, and the client is locked
	for i := 0; i < 6; i++ {
		call(t, s.handle2FA, http.MethodPost, "/api/auth/2fa", `{"pending":"`+lr.Pending+`","code":"111111"}`)
	}
	if rr := call(t, s.handle2FA, http.MethodPost, "/api/auth/2fa", `{"pending":"`+lr.Pending+`","code":"`+totpNow(t, enr.Secret, time.Now().Add(30*time.Second))+`"}`); rr.Code != http.StatusTooManyRequests || !strings.Contains(rr.Body.String(), "locked") {
		t.Fatalf("pending login survived too many wrong codes: %d %s", rr.Code, rr.Body)
	}

}

// Live-Apply with rollback: a change armed with ?confirm= is reverted when
// it is not confirmed in time, and kept when it is.
func TestLiveApplyRollback(t *testing.T) {
	s := testAdmin(t)
	s.apply = newLiveApply()
	s.store.SetSetting("strategy", "failover")
	rr := call(t, s.handleSettings, http.MethodPut, "/api/settings?confirm=15", `{"strategy":"wrr"}`)
	var resp struct {
		Token string `json:"rollback_token"`
	}
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if rr.Code != 200 || resp.Token == "" {
		t.Fatalf("armed change: %d %s", rr.Code, rr.Body)
	}
	if v, _ := s.store.GetSetting("strategy"); v != "wrr" {
		t.Fatalf("change not applied: %q", v)
	}
	s.rollback(resp.Token) // what the timer does when nobody confirms
	if v, _ := s.store.GetSetting("strategy"); v != "failover" {
		t.Fatalf("not rolled back: %q", v)
	}
	// confirmed in time: kept, and a late rollback does nothing
	rr = call(t, s.handleSettings, http.MethodPut, "/api/settings?confirm=15", `{"strategy":"wrr"}`)
	json.Unmarshal(rr.Body.Bytes(), &resp)
	if rr := call(t, s.handleApplyConfirm, http.MethodPost, "/api/apply/confirm", `{"token":"`+resp.Token+`"}`); rr.Code != 200 {
		t.Fatalf("confirm: %d %s", rr.Code, rr.Body)
	}
	s.rollback(resp.Token)
	if v, _ := s.store.GetSetting("strategy"); v != "wrr" {
		t.Fatalf("confirmed change was reverted: %q", v)
	}
	if e, _ := s.store.ListAudit(5); len(e) == 0 || e[0].Action != "confirm" {
		t.Fatalf("audit: %+v", e)
	}
}
