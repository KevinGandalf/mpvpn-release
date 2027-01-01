package web

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/auth"
	qrcode "github.com/skip2/go-qrcode"
)

func (s *AdminServer) completeLogin(w http.ResponseWriter, r *http.Request) {
	s.auth.Clear(clientIP(r))
	token, err := s.auth.NewSession()
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	auth.SetSessionCookie(w, token, s.useTLS)
	jsonOK(w, map[string]string{"status": "ok"})
}

// POST /api/auth/2fa {pending, code} – TOTP step of a pending login.
func (s *AdminServer) handle2FA(w http.ResponseWriter, r *http.Request) {
	var req struct{ Pending, Code string }
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil {
		jsonError(w, "invalid request", http.StatusBadRequest)
		return
	}
	done, err := s.auth.Try(clientIP(r))
	if err != nil {
		jsonError(w, err.Error(), http.StatusTooManyRequests)
		return
	}
	err = s.twofa.VerifyPendingTOTP(req.Pending, req.Code)
	done(err == nil)
	if err != nil {
		jsonError(w, err.Error(), http.StatusUnauthorized)
		return
	}
	s.completeLogin(w, r)
}

// POST /api/auth/webauthn/login/begin {pending}
func (s *AdminServer) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	var req struct{ Pending string }
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil {
		jsonError(w, "invalid request", http.StatusBadRequest)
		return
	}
	options, err := s.twofa.BeginWebAuthnLogin(r, req.Pending)
	if err != nil {
		jsonError(w, err.Error(), http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(options)
}

// POST /api/auth/webauthn/login/finish?pending=... with the assertion as body
func (s *AdminServer) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	pending := r.URL.Query().Get("pending")
	if r.Method != http.MethodPost || pending == "" {
		jsonError(w, "invalid request", http.StatusBadRequest)
		return
	}
	done, err := s.auth.Try(clientIP(r))
	if err != nil {
		jsonError(w, err.Error(), http.StatusTooManyRequests)
		return
	}
	err = s.twofa.FinishWebAuthnLogin(r, pending)
	done(err == nil)
	if err != nil {
		jsonError(w, err.Error(), http.StatusUnauthorized)
		return
	}
	s.completeLogin(w, r)
}

// --- enrollment (session required) ---

func (s *AdminServer) handleTwoFAStatus(w http.ResponseWriter, r *http.Request) {
	keys, _ := s.twofa.Keys()
	type key struct {
		ID, Label, CreatedAt, LastUsed string
	}
	out := struct {
		TOTP    bool     `json:"totp"`
		Keys    []key    `json:"keys"`
		Methods []string `json:"methods"`
	}{Methods: s.twofa.Methods(), Keys: []key{}}
	for _, m := range s.twofa.Methods() {
		if m == "totp" {
			out.TOTP = true
		}
	}
	for _, k := range keys {
		out.Keys = append(out.Keys, key{ID: k.ID, Label: k.Label, CreatedAt: k.CreatedAt, LastUsed: k.LastUsed})
	}
	jsonOK(w, out)
}

func (s *AdminServer) handleTOTPBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.confirmPassword(w, r) {
		return
	}
	enr, err := s.twofa.BeginTOTP("admin@" + hostOnly(r.Host))
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	qr := ""
	if png, err := qrcode.Encode(enr.URI, qrcode.Medium, 220); err == nil {
		qr = "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
	}
	jsonOK(w, map[string]string{"secret": enr.Secret, "uri": enr.URI, "qr": qr})
}

func (s *AdminServer) handleTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct{ Code string }
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil {
		jsonError(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := s.twofa.ConfirmTOTP(req.Code); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.store.LogAudit("enable", "2fa", "totp", "TOTP activated")
	jsonOK(w, map[string]string{"status": "ok"})
}

// reauth: removing a second factor needs the admin password again, so a
// stolen session cannot switch 2FA off.
func (s *AdminServer) reauth(w http.ResponseWriter, r *http.Request, password string) bool {
	if err := s.auth.CheckPassword(clientIP(r), password); err != nil {
		jsonError(w, "password required to change two-factor sign-in: "+err.Error(), http.StatusForbidden)
		return false
	}
	return true
}

func (s *AdminServer) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	var req struct{ Password string }
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil {
		jsonError(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !s.reauth(w, r, req.Password) {
		return
	}
	if err := s.twofa.DisableTOTP(); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.store.LogAudit("disable", "2fa", "totp", "TOTP removed")
	jsonOK(w, map[string]string{"status": "ok"})
}

func (s *AdminServer) handleWebAuthnRegBegin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.confirmPassword(w, r) {
		return
	}
	options, nonce, err := s.twofa.BeginWebAuthnRegister(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-WebAuthn-Nonce", nonce)
	_, _ = w.Write(options)
}

func (s *AdminServer) handleWebAuthnRegFinish(w http.ResponseWriter, r *http.Request) {
	nonce := r.URL.Query().Get("nonce")
	label := r.URL.Query().Get("label")
	if r.Method != http.MethodPost || nonce == "" {
		jsonError(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := s.twofa.FinishWebAuthnRegister(r, nonce, label); err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.store.LogAudit("enable", "2fa", "webauthn", "security key added: "+label)
	jsonOK(w, map[string]string{"status": "ok"})
}

// DELETE /api/twofa/webauthn/<id>
func (s *AdminServer) handleWebAuthnDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/twofa/webauthn/")
	if id == "" {
		jsonError(w, "missing id", http.StatusBadRequest)
		return
	}
	var req struct{ Password string }
	_ = json.NewDecoder(r.Body).Decode(&req)
	if !s.reauth(w, r, req.Password) {
		return
	}
	if err := s.twofa.DeleteKey(id); err != nil {
		jsonError(w, err.Error(), http.StatusNotFound)
		return
	}
	_ = s.store.LogAudit("disable", "2fa", "webauthn", "security key removed")
	jsonOK(w, map[string]string{"status": "ok"})
}

func hostOnly(h string) string {
	if i := strings.IndexByte(h, ':'); i >= 0 {
		return h[:i]
	}
	return h
}
