package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

const (
	sessionCookieName = "mpvpn_session"
	sessionDuration   = 24 * time.Hour
	maxLoginAttempts  = 5
	lockoutDuration   = 15 * time.Minute
)

type Manager struct {
	store    *store.Store
	sessions sync.Map

	// Failed logins are tracked per client address: a global counter let
	// anyone on the LAN lock the admin out for good by sending five wrong
	// passwords every 15 minutes.
	mu       sync.Mutex
	failures map[string]*failure
}

type failure struct {
	count       int
	lockedUntil time.Time
	last        time.Time
}

type Session struct {
	Token     string
	CreatedAt time.Time
	ExpiresAt time.Time
}

func New(s *store.Store) *Manager {
	m := &Manager{store: s, failures: map[string]*failure{}}
	go m.cleanupLoop()
	return m
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func (m *Manager) SetPassword(password string) error {
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	return m.store.SetSetting("admin_password_hash", hash)
}

func (m *Manager) HasPassword() bool {
	hash, _ := m.store.GetSetting("admin_password_hash")
	return hash != ""
}

// Login checks the password for a client without a known address.
func (m *Manager) Login(password string) (string, error) { return m.LoginFrom("", password) }

// LoginFrom checks the password and opens a session. After maxLoginAttempts
// wrong passwords from the same client address that address is locked out
// for lockoutDuration; other clients are not affected.
func (m *Manager) LoginFrom(client, password string) (string, error) {
	if err := m.checkPassword(client, password); err != nil {
		return "", err
	}
	return m.newSession()
}

// CheckPassword verifies the password (with per-client lockout) WITHOUT opening
// a session. Used by the two-factor flow between the password and the second
// factor. On success a session is opened separately with NewSession.
func (m *Manager) CheckPassword(client, password string) error {
	return m.checkPassword(client, password)
}

// NewSession opens an authenticated session and returns its token.
func (m *Manager) NewSession() (string, error) { return m.newSession() }

// checkPassword verifies password against the stored hash with per-client
// lockout.
func (m *Manager) checkPassword(client, password string) error {
	if wait := m.lockedFor(client); wait > 0 {
		return errors.New("too many attempts, locked for " + wait.Round(time.Second).String())
	}
	hash, err := m.store.GetSetting("admin_password_hash")
	if err != nil || hash == "" {
		return errors.New("no password configured")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		m.recordFailure(client)
		return errors.New("invalid password")
	}
	m.mu.Lock()
	delete(m.failures, client)
	m.mu.Unlock()
	return nil
}

func (m *Manager) lockedFor(client string) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	if f := m.failures[client]; f != nil && time.Now().Before(f.lockedUntil) {
		return time.Until(f.lockedUntil)
	}
	return 0
}

func (m *Manager) recordFailure(client string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	f := m.failures[client]
	if f == nil || now.Sub(f.last) > lockoutDuration {
		f = &failure{}
		m.failures[client] = f
	}
	f.count++
	f.last = now
	if f.count >= maxLoginAttempts {
		f.lockedUntil = now.Add(lockoutDuration)
		f.count = 0
		slog.Warn("auth: client locked out after too many failed logins",
			"client", client, "locked_until", f.lockedUntil)
	}
	if len(m.failures) > 10000 { // bound memory under a spray of addresses
		for k, v := range m.failures {
			if now.After(v.lockedUntil) && now.Sub(v.last) > lockoutDuration {
				delete(m.failures, k)
			}
		}
	}
}

// LockedFor reports how long client is still locked out (0 = not locked).
func (m *Manager) LockedFor(client string) time.Duration { return m.lockedFor(client) }

// Fail counts a failed secret check (e.g. a wrong setup PIN) for client
// towards the same lockout as wrong passwords.
func (m *Manager) Fail(client string) { m.recordFailure(client) }

// ChangePassword replaces the admin password after checking the current one,
// ends every session and returns a new one for the caller.
func (m *Manager) ChangePassword(client, current, next string) (string, error) {
	if err := m.checkPassword(client, current); err != nil {
		return "", err
	}
	if current == next {
		return "", errors.New("the new password must differ from the current one")
	}
	if err := m.SetPassword(next); err != nil {
		return "", err
	}
	m.sessions.Range(func(k, _ any) bool { m.sessions.Delete(k); return true })
	m.store.DeleteAllSessions()
	slog.Info("auth: admin password changed, all sessions ended")
	return m.newSession()
}

func (m *Manager) newSession() (string, error) {
	token := generateToken()
	session := &Session{
		Token:     token,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(sessionDuration),
	}
	m.sessions.Store(token, session)
	if err := m.store.PutSession(hashToken(token), session.ExpiresAt.Unix()); err != nil {
		slog.Warn("auth: persist session failed", "error", err)
	}

	slog.Info("auth: login successful")
	return token, nil
}

func (m *Manager) Logout(token string) {
	m.sessions.Delete(token)
	m.store.DeleteSession(hashToken(token))
}

func (m *Manager) ValidateSession(token string) bool {
	if token == "" {
		return false
	}
	if val, ok := m.sessions.Load(token); ok {
		session := val.(*Session)
		if time.Now().After(session.ExpiresAt) {
			m.Logout(token)
			return false
		}
		return true
	}
	exp, ok := m.store.GetSessionExpiry(hashToken(token))
	if !ok || time.Now().Unix() > exp {
		if ok {
			m.store.DeleteSession(hashToken(token))
		}
		return false
	}
	m.sessions.Store(token, &Session{
		Token:     token,
		ExpiresAt: time.Unix(exp, 0),
	})
	return true
}

func (m *Manager) Middleware(next http.Handler, publicPaths []string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, p := range publicPaths {
			if r.URL.Path == p {
				next.ServeHTTP(w, r)
				return
			}
		}

		if !m.HasPassword() {
			if r.URL.Path == "/api/auth/setup" || r.URL.Path == "/setup" {
				next.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == "/" || r.URL.Path == "/login" {
				http.Redirect(w, r, "/setup", http.StatusFound)
				return
			}
		}

		if r.URL.Path == "/api/auth/login" || r.URL.Path == "/login" {
			next.ServeHTTP(w, r)
			return
		}

		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || !m.ValidateSession(cookie.Value) {
			if isAPIRequest(r) {
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			} else {
				http.Redirect(w, r, "/login", http.StatusFound)
			}
			return
		}

		next.ServeHTTP(w, r)
	})
}

func SetSessionCookie(w http.ResponseWriter, token string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionDuration.Seconds()),
	})
}

func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
}

func isAPIRequest(r *http.Request) bool {
	return r.Header.Get("Accept") == "application/json" ||
		r.Header.Get("Content-Type") == "application/json" ||
		len(r.URL.Path) > 4 && r.URL.Path[:5] == "/api/"
}

func generateToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (m *Manager) cleanupLoop() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		m.sessions.Range(func(key, val interface{}) bool {
			session := val.(*Session)
			if now.After(session.ExpiresAt) {
				m.sessions.Delete(key)
			}
			return true
		})
		m.store.DeleteExpiredSessions(now.Unix())
	}
}
