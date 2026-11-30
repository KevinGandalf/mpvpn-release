package auth

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/go-webauthn/webauthn/webauthn"
)

// TwoFactor adds an optional second login factor to the admin UI: a TOTP app
// and/or one or more WebAuthn security keys (passkeys). WebAuthn needs a real hostname as the Relying Party
// ID, so it is derived from the request Host and only works over HTTPS on a
// name, not a bare IP.
type TwoFactor struct {
	store  *store.Store
	issuer string

	mu        sync.Mutex
	regData   map[string]*webauthn.SessionData // enrollment ceremonies, keyed by nonce
	loginData map[string]*pending2FA           // after password: pending login
	newTOTP   string                           // secret being enrolled (RAM until confirmed)
	lastStep  int64                            // TOTP time step last accepted (no reuse)
}

// maxCodeTries is how many wrong codes one pending login allows.
const maxCodeTries = 5

type pending2FA struct {
	expires time.Time
	tries   int
	wa      *webauthn.SessionData // nil until a WebAuthn login begins
}

func NewTwoFactor(s *store.Store, issuer string) *TwoFactor {
	if issuer == "" {
		issuer = "MPVPN"
	}
	tf := &TwoFactor{store: s, issuer: issuer, regData: map[string]*webauthn.SessionData{}, loginData: map[string]*pending2FA{}}
	go tf.gc()
	return tf
}

// Enabled reports whether any second factor is set up.
func (tf *TwoFactor) Enabled() bool {
	_, en, _ := tf.store.TOTPSecret()
	return en || tf.store.HasWebAuthn()
}

// Methods lists the enabled factors ("totp", "webauthn").
func (tf *TwoFactor) Methods() []string {
	var m []string
	if _, en, _ := tf.store.TOTPSecret(); en {
		m = append(m, "totp")
	}
	if tf.store.HasWebAuthn() {
		m = append(m, "webauthn")
	}
	return m
}

// --- pending login (between password and second factor) ---

// NewPending opens a short-lived pending-login token after the password check.
func (tf *TwoFactor) NewPending() string {
	tok := generateToken()
	tf.mu.Lock()
	tf.loginData[tok] = &pending2FA{expires: time.Now().Add(5 * time.Minute)}
	tf.mu.Unlock()
	return tok
}

func (tf *TwoFactor) pending(tok string) (*pending2FA, bool) {
	tf.mu.Lock()
	defer tf.mu.Unlock()
	p, ok := tf.loginData[tok]
	if !ok || time.Now().After(p.expires) {
		delete(tf.loginData, tok)
		return nil, false
	}
	return p, true
}

func (tf *TwoFactor) clearPending(tok string) {
	tf.mu.Lock()
	delete(tf.loginData, tok)
	tf.mu.Unlock()
}

// VerifyPendingTOTP completes a pending login with a TOTP code.
func (tf *TwoFactor) VerifyPendingTOTP(tok, code string) error {
	p, ok := tf.pending(tok)
	if !ok {
		return errors.New("login session expired, start again")
	}
	if err := tf.CheckTOTP(code); err != nil {
		tf.mu.Lock()
		p.tries++
		if p.tries >= maxCodeTries {
			delete(tf.loginData, tok) // too many wrong codes: password again
		}
		tf.mu.Unlock()
		return err
	}
	tf.clearPending(tok)
	return nil
}

// CheckTOTP verifies a code of the enabled TOTP secret; a code is accepted
// only once (replay within its 30 s window is refused).
func (tf *TwoFactor) CheckTOTP(code string) error {
	secret, en, err := tf.store.TOTPSecret()
	if err != nil || !en {
		return errors.New("TOTP is not enabled")
	}
	step, ok := verifyTOTPStep(secret, code, time.Now())
	tf.mu.Lock()
	defer tf.mu.Unlock()
	if !ok {
		return errors.New("wrong code")
	}
	if step <= tf.lastStep {
		return errors.New("this code was already used – wait for the next one")
	}
	tf.lastStep = step
	return nil
}

// --- TOTP enrollment ---

type TOTPEnroll struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// BeginTOTP starts an enrollment. The new secret stays in RAM until it is
// confirmed – an enabled TOTP keeps working meanwhile.
func (tf *TwoFactor) BeginTOTP(account string) (*TOTPEnroll, error) {
	secret := NewTOTPSecret()
	tf.mu.Lock()
	tf.newTOTP = secret
	tf.mu.Unlock()
	return &TOTPEnroll{Secret: secret, URI: TOTPURI(secret, tf.issuer, account)}, nil
}

// ConfirmTOTP activates TOTP once the user proves they scanned it.
func (tf *TwoFactor) ConfirmTOTP(code string) error {
	tf.mu.Lock()
	secret := tf.newTOTP
	tf.mu.Unlock()
	if secret == "" {
		return errors.New("start the TOTP setup first")
	}
	if !VerifyTOTP(secret, code) {
		return errors.New("wrong code – check the time on your phone and try again")
	}
	if err := tf.store.SetTOTPSecret(secret, true); err != nil {
		return err
	}
	tf.mu.Lock()
	tf.newTOTP = ""
	tf.mu.Unlock()
	return nil
}

func (tf *TwoFactor) DisableTOTP() error { return tf.store.SetTOTPSecret("", false) }

// --- WebAuthn ---

func (tf *TwoFactor) webAuthn(r *http.Request) (*webauthn.WebAuthn, error) {
	host := r.Host
	if h, _, err := splitHostPort(host); err == nil {
		host = h
	}
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
		scheme = "http"
	}
	origin := scheme + "://" + r.Host
	return webauthn.New(&webauthn.Config{
		RPID:          host,
		RPDisplayName: tf.issuer,
		RPOrigins:     []string{origin},
	})
}

func splitHostPort(hostport string) (host, port string, err error) {
	u := url.URL{Host: hostport}
	return u.Hostname(), u.Port(), nil
}

// adminUser is the single admin identity for WebAuthn.
type adminUser struct {
	id    []byte
	creds []webauthn.Credential
}

func (u *adminUser) WebAuthnID() []byte                         { return u.id }
func (u *adminUser) WebAuthnName() string                       { return "admin" }
func (u *adminUser) WebAuthnDisplayName() string                { return "MPVPN admin" }
func (u *adminUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (tf *TwoFactor) user() (*adminUser, error) {
	idB64, _ := tf.store.GetSetting("admin_webauthn_uid")
	var id []byte
	if idB64 != "" {
		id, _ = base64.StdEncoding.DecodeString(idB64)
	}
	if len(id) == 0 {
		id = make([]byte, 32)
		_, _ = rand.Read(id)
		_ = tf.store.SetSetting("admin_webauthn_uid", base64.StdEncoding.EncodeToString(id))
	}
	rows, err := tf.store.WebAuthnCreds()
	if err != nil {
		return nil, err
	}
	u := &adminUser{id: id}
	for _, row := range rows {
		var c webauthn.Credential
		if json.Unmarshal(row.Cred, &c) == nil {
			u.creds = append(u.creds, c)
		}
	}
	return u, nil
}

// BeginWebAuthnRegister starts enrolling a new security key (logged-in admin).
func (tf *TwoFactor) BeginWebAuthnRegister(r *http.Request) ([]byte, string, error) {
	wa, err := tf.webAuthn(r)
	if err != nil {
		return nil, "", err
	}
	u, err := tf.user()
	if err != nil {
		return nil, "", err
	}
	options, session, err := wa.BeginRegistration(u)
	if err != nil {
		return nil, "", err
	}
	nonce := generateToken()
	tf.mu.Lock()
	tf.regData[nonce] = session
	tf.mu.Unlock()
	body, err := json.Marshal(options)
	return body, nonce, err
}

// FinishWebAuthnRegister stores the new credential.
func (tf *TwoFactor) FinishWebAuthnRegister(r *http.Request, nonce, label string) error {
	tf.mu.Lock()
	session := tf.regData[nonce]
	delete(tf.regData, nonce)
	tf.mu.Unlock()
	if session == nil {
		return errors.New("registration session expired, start again")
	}
	wa, err := tf.webAuthn(r)
	if err != nil {
		return err
	}
	u, err := tf.user()
	if err != nil {
		return err
	}
	cred, err := wa.FinishRegistration(u, *session, r)
	if err != nil {
		return fmt.Errorf("registration failed: %w", err)
	}
	blob, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	if label == "" {
		label = "Security key"
	}
	return tf.store.AddWebAuthnCred(base64.RawURLEncoding.EncodeToString(cred.ID), label, blob)
}

// BeginWebAuthnLogin starts the WebAuthn step of a pending login.
func (tf *TwoFactor) BeginWebAuthnLogin(r *http.Request, pendingTok string) ([]byte, error) {
	p, ok := tf.pending(pendingTok)
	if !ok {
		return nil, errors.New("login session expired, start again")
	}
	wa, err := tf.webAuthn(r)
	if err != nil {
		return nil, err
	}
	u, err := tf.user()
	if err != nil {
		return nil, err
	}
	options, session, err := wa.BeginLogin(u)
	if err != nil {
		return nil, err
	}
	tf.mu.Lock()
	p.wa = session
	tf.mu.Unlock()
	return json.Marshal(options)
}

// FinishWebAuthnLogin completes the WebAuthn step and clears the pending login.
func (tf *TwoFactor) FinishWebAuthnLogin(r *http.Request, pendingTok string) error {
	p, ok := tf.pending(pendingTok)
	if !ok || p.wa == nil {
		return errors.New("login session expired, start again")
	}
	wa, err := tf.webAuthn(r)
	if err != nil {
		return err
	}
	u, err := tf.user()
	if err != nil {
		return err
	}
	cred, err := wa.FinishLogin(u, *p.wa, r)
	if err != nil {
		return fmt.Errorf("security key check failed: %w", err)
	}
	// Persist the updated sign counter.
	if blob, err := json.Marshal(cred); err == nil {
		_ = tf.store.UpdateWebAuthnCred(base64.RawURLEncoding.EncodeToString(cred.ID), blob)
	}
	tf.clearPending(pendingTok)
	return nil
}

// Keys lists the enrolled security keys.
func (tf *TwoFactor) Keys() ([]store.WebAuthnCred, error) { return tf.store.WebAuthnCreds() }

func (tf *TwoFactor) DeleteKey(id string) error { return tf.store.DeleteWebAuthnCred(id) }

func (tf *TwoFactor) gc() {
	t := time.NewTicker(2 * time.Minute)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		tf.mu.Lock()
		for k, p := range tf.loginData {
			if now.After(p.expires) {
				delete(tf.loginData, k)
			}
		}
		tf.mu.Unlock()
	}
}
