package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Two-factor state lives in the admin DB (RAM-disk: saved to the USB vault with
// the rest). The TOTP secret is encrypted with the master key; WebAuthn stores
// public keys only, which are not secret.

func (s *Store) twofaSchema() error {
	_, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS webauthn_creds (
		id TEXT PRIMARY KEY,
		label TEXT NOT NULL DEFAULT '',
		cred BLOB NOT NULL,
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		last_used TEXT NOT NULL DEFAULT ''
	)`)
	return err
}

// --- TOTP ---

// SetTOTPSecret stores (encrypted) or clears the TOTP secret. enabled marks it
// active; an unverified secret is stored with enabled=false during enrollment.
func (s *Store) SetTOTPSecret(secret string, enabled bool) error {
	if secret == "" {
		if err := s.SetSetting("admin_totp_secret", ""); err != nil {
			return err
		}
		return s.SetSetting("admin_totp_enabled", "0")
	}
	sealed, err := s.sealConf(secret)
	if err != nil {
		return err
	}
	if err := s.SetSetting("admin_totp_secret", sealed); err != nil {
		return err
	}
	v := "0"
	if enabled {
		v = "1"
	}
	return s.SetSetting("admin_totp_enabled", v)
}

// TOTPSecret returns the stored secret (decrypted) and whether it is enabled.
func (s *Store) TOTPSecret() (secret string, enabled bool, err error) {
	raw, err := s.GetSetting("admin_totp_secret")
	if err != nil || raw == "" {
		return "", false, err
	}
	secret, err = s.unsealConf(raw)
	if err != nil {
		return "", false, err
	}
	en, _ := s.GetSetting("admin_totp_enabled")
	return secret, en == "1", nil
}

// --- WebAuthn credentials ---

type WebAuthnCred struct {
	ID        string          `json:"id"`
	Label     string          `json:"label"`
	Cred      json.RawMessage `json:"-"`
	CreatedAt string          `json:"created_at"`
	LastUsed  string          `json:"last_used,omitempty"`
}

func (s *Store) AddWebAuthnCred(id, label string, cred []byte) error {
	if err := s.twofaSchema(); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO webauthn_creds (id,label,cred,created_at) VALUES (?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET label=excluded.label, cred=excluded.cred`,
		id, label, cred, time.Now().UTC().Format(time.RFC3339))
	return err
}

func (s *Store) WebAuthnCreds() ([]WebAuthnCred, error) {
	if err := s.twofaSchema(); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT id,label,cred,created_at,last_used FROM webauthn_creds ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebAuthnCred
	for rows.Next() {
		var c WebAuthnCred
		var blob []byte
		if err := rows.Scan(&c.ID, &c.Label, &blob, &c.CreatedAt, &c.LastUsed); err != nil {
			return nil, err
		}
		c.Cred = blob
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpdateWebAuthnCred(id string, cred []byte) error {
	_, err := s.db.Exec(`UPDATE webauthn_creds SET cred=?, last_used=? WHERE id=?`,
		cred, time.Now().UTC().Format(time.RFC3339), id)
	return err
}

func (s *Store) DeleteWebAuthnCred(id string) error {
	res, err := s.db.Exec(`DELETE FROM webauthn_creds WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("credential not found")
	}
	return nil
}

func (s *Store) HasWebAuthn() bool {
	if s.twofaSchema() != nil {
		return false
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM webauthn_creds`).Scan(&n); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false
	}
	return n > 0
}
