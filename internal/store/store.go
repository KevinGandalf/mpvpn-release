package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"

	_ "modernc.org/sqlite"
)

type Store struct {
	db      *sql.DB
	key     []byte
	path    string
	persist string
	ramdisk bool

	// The audit log lives in RAM only (a ring buffer): it is never written to
	// SQLite and so never reaches the USB vault – actions are visible while the
	// box runs and gone after a reboot, which is what an appliance audit trail
	// should be. auditMax bounds it.
	auditMu  sync.Mutex
	auditLog []AuditEntry
	auditSeq int64
}

const auditMax = 500

func Open(path string) (*Store, error) {
	return open(path, "", false)
}

func OpenRamdisk(persistPath string) (*Store, error) {
	if persistPath == "" {
		persistPath = "/var/lib/mpvpn/mpvpn.db"
	}
	return open("/dev/shm/mpvpn/mpvpn.db", persistPath, true)
}

func open(path, persist string, ramdisk bool) (*Store, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}

	if ramdisk {
		if err := os.MkdirAll(filepath.Dir(persist), 0700); err != nil {
			return nil, fmt.Errorf("create persist dir: %w", err)
		}
		if _, err := os.Stat(persist); err == nil {
			if copyErr := copyFile(persist, path); copyErr != nil {
				slog.Warn("store: restore ramdisk from persist failed", "error", copyErr)
			}
		}
	}

	db, err := sql.Open("sqlite", path+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}

	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(0)

	s := &Store{db: db, path: path, persist: persist, ramdisk: ramdisk}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}

	slog.Info("store: database opened", "path", path, "ramdisk", ramdisk)
	return s, nil
}

func (s *Store) SetMasterKey(key []byte) { s.key = key }

func (s *Store) Close() error {
	if s.ramdisk && s.persist != "" {
		if _, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			slog.Warn("store: wal checkpoint", "error", err)
		}
		if err := copyFile(s.path, s.persist); err != nil {
			slog.Warn("store: persist ramdisk failed", "error", err)
		} else {
			slog.Info("store: ramdisk persisted", "path", s.persist)
		}
	}
	return s.db.Close()
}

func copyFile(src, dst string) error {
	in, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, in, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func (s *Store) migrate() error {
	migrations := []string{
		`CREATE TABLE IF NOT EXISTS uplinks (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT UNIQUE NOT NULL,
			weight INTEGER NOT NULL DEFAULT 1,
			conf TEXT NOT NULL,
			local_ip TEXT NOT NULL,
			mtu INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL DEFAULT (datetime('now')),
			updated_at TEXT NOT NULL DEFAULT (datetime('now'))
		)`,
		`CREATE TABLE IF NOT EXISTS rules (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			priority INTEGER NOT NULL DEFAULT 0,
			dst_ip TEXT NOT NULL DEFAULT '',
			domain TEXT NOT NULL DEFAULT '',
			dst_port INTEGER NOT NULL DEFAULT 0,
			proto INTEGER NOT NULL DEFAULT 0,
			uplink_name TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL DEFAULT (datetime('now'))
		)`,
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at TEXT NOT NULL DEFAULT (datetime('now'))
		)`,
		`CREATE TABLE IF NOT EXISTS audit_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			action TEXT NOT NULL,
			entity TEXT NOT NULL,
			entity_id TEXT NOT NULL DEFAULT '',
			details TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL DEFAULT (datetime('now'))
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			token_hash TEXT PRIMARY KEY,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS lists (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT UNIQUE NOT NULL,
			uplink_name TEXT NOT NULL,
			priority INTEGER NOT NULL DEFAULT 100,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL DEFAULT (datetime('now'))
		)`,
		`CREATE TABLE IF NOT EXISTS list_entries (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			list_id INTEGER NOT NULL,
			kind TEXT NOT NULL,
			value TEXT NOT NULL,
			FOREIGN KEY(list_id) REFERENCES lists(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS dhcp_leases (
			mac TEXT PRIMARY KEY,
			ip TEXT NOT NULL,
			hostname TEXT NOT NULL DEFAULT '',
			expires INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS dhcp_static (
			mac TEXT PRIMARY KEY,
			ip TEXT UNIQUE NOT NULL,
			hostname TEXT NOT NULL DEFAULT ''
		)`,
	}

	for _, m := range migrations {
		if _, err := s.db.Exec(m); err != nil {
			return err
		}
	}
	// The audit log is RAM only now; drop entries older versions wrote to disk
	// (they would otherwise travel on in the vault and in backups).
	_, _ = s.db.Exec(`DELETE FROM audit_log`)
	// columns added later (an existing column is fine)
	for _, m := range []string{
		`ALTER TABLE uplinks ADD COLUMN pq INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE rules ADD COLUMN src_ip TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := s.db.Exec(m); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}
	return nil
}

func (s *Store) sealConf(conf string) (string, error) {
	if len(s.key) == 0 || conf == "" || mpvcrypto.IsEncrypted(conf) {
		return conf, nil
	}
	return mpvcrypto.EncryptWithKey([]byte(conf), s.key)
}

func (s *Store) unsealConf(conf string) (string, error) {
	if !mpvcrypto.IsEncrypted(conf) {
		return conf, nil
	}
	if len(s.key) == 0 {
		return "", fmt.Errorf("encrypted conf but no master key")
	}
	pt, err := mpvcrypto.DecryptWithKey(conf, s.key)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

type UplinkRow struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Weight  int    `json:"weight"`
	Conf    string `json:"conf"`
	LocalIP string `json:"local_ip"`
	MTU     int    `json:"mtu"`
	Enabled bool   `json:"enabled"`
	// PQ requires a post-quantum (hybrid ML-KEM) key exchange; OpenVPN only.
	PQ bool `json:"pq"`
	// Type is "wireguard" or "openvpn" (filled in by the admin API, not stored).
	Type      string `json:"type,omitempty"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

func (s *Store) ListUplinks() ([]UplinkRow, error) {
	rows, err := s.db.Query(`SELECT id, name, weight, conf, local_ip, mtu, enabled, pq, created_at, updated_at FROM uplinks ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var uplinks []UplinkRow
	for rows.Next() {
		var u UplinkRow
		var enabled, pq int
		if err := rows.Scan(&u.ID, &u.Name, &u.Weight, &u.Conf, &u.LocalIP, &u.MTU, &enabled, &pq, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		u.Enabled, u.PQ = enabled == 1, pq == 1
		plain, err := s.unsealConf(u.Conf)
		if err != nil {
			return nil, fmt.Errorf("decrypt uplink %s: %w", u.Name, err)
		}
		u.Conf = plain
		uplinks = append(uplinks, u)
	}
	return uplinks, rows.Err()
}

func (s *Store) GetUplink(id int64) (*UplinkRow, error) {
	var u UplinkRow
	var enabled, pq int
	err := s.db.QueryRow(`SELECT id, name, weight, conf, local_ip, mtu, enabled, pq, created_at, updated_at FROM uplinks WHERE id=?`, id).
		Scan(&u.ID, &u.Name, &u.Weight, &u.Conf, &u.LocalIP, &u.MTU, &enabled, &pq, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, err
	}
	u.Enabled, u.PQ = enabled == 1, pq == 1
	plain, err := s.unsealConf(u.Conf)
	if err != nil {
		return nil, err
	}
	u.Conf = plain
	return &u, nil
}

func (s *Store) CreateUplink(u *UplinkRow) (int64, error) {
	conf, err := s.sealConf(u.Conf)
	if err != nil {
		return 0, err
	}
	res, err := s.db.Exec(`INSERT INTO uplinks (name, weight, conf, local_ip, mtu, enabled, pq) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		u.Name, u.Weight, conf, u.LocalIP, u.MTU, boolToInt(u.Enabled), boolToInt(u.PQ))
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	s.audit("create", "uplink", fmt.Sprint(id), u.Name)
	return id, nil
}

func (s *Store) UpdateUplink(u *UplinkRow) error {
	conf := u.Conf
	if conf == "***" || conf == "" {
		// keep existing encrypted conf
		_, err := s.db.Exec(`UPDATE uplinks SET name=?, weight=?, local_ip=?, mtu=?, enabled=?, pq=?, updated_at=datetime('now') WHERE id=?`,
			u.Name, u.Weight, u.LocalIP, u.MTU, boolToInt(u.Enabled), boolToInt(u.PQ), u.ID)
		if err == nil {
			s.audit("update", "uplink", fmt.Sprint(u.ID), u.Name)
		}
		return err
	}
	sealed, err := s.sealConf(conf)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE uplinks SET name=?, weight=?, conf=?, local_ip=?, mtu=?, enabled=?, pq=?, updated_at=datetime('now') WHERE id=?`,
		u.Name, u.Weight, sealed, u.LocalIP, u.MTU, boolToInt(u.Enabled), boolToInt(u.PQ), u.ID)
	if err == nil {
		s.audit("update", "uplink", fmt.Sprint(u.ID), u.Name)
	}
	return err
}

func (s *Store) DeleteUplink(id int64) error {
	var name string
	_ = s.db.QueryRow(`SELECT name FROM uplinks WHERE id=?`, id).Scan(&name)
	_, err := s.db.Exec(`DELETE FROM uplinks WHERE id=?`, id)
	if err == nil {
		s.audit("delete", "uplink", fmt.Sprint(id), name)
	}
	return err
}

type RuleRow struct {
	ID         int64  `json:"id"`
	Priority   int    `json:"priority"`
	SrcIP      string `json:"src_ip"`
	DstIP      string `json:"dst_ip"`
	Domain     string `json:"domain"`
	DstPort    int    `json:"dst_port"`
	Proto      int    `json:"proto"`
	UplinkName string `json:"uplink_name"`
	Enabled    bool   `json:"enabled"`
	CreatedAt  string `json:"created_at"`
}

func (s *Store) ListRules() ([]RuleRow, error) {
	rows, err := s.db.Query(`SELECT id, priority, src_ip, dst_ip, domain, dst_port, proto, uplink_name, enabled, created_at FROM rules ORDER BY priority, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var rules []RuleRow
	for rows.Next() {
		var r RuleRow
		var enabled int
		if err := rows.Scan(&r.ID, &r.Priority, &r.SrcIP, &r.DstIP, &r.Domain, &r.DstPort, &r.Proto, &r.UplinkName, &enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = enabled == 1
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

func (s *Store) CreateRule(r *RuleRow) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO rules (priority, src_ip, dst_ip, domain, dst_port, proto, uplink_name, enabled) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Priority, r.SrcIP, r.DstIP, r.Domain, r.DstPort, r.Proto, r.UplinkName, boolToInt(r.Enabled))
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	s.audit("create", "rule", fmt.Sprint(id), r.Domain+"/"+r.DstIP)
	return id, nil
}

func (s *Store) UpdateRule(r *RuleRow) error {
	_, err := s.db.Exec(`UPDATE rules SET priority=?, src_ip=?, dst_ip=?, domain=?, dst_port=?, proto=?, uplink_name=?, enabled=? WHERE id=?`,
		r.Priority, r.SrcIP, r.DstIP, r.Domain, r.DstPort, r.Proto, r.UplinkName, boolToInt(r.Enabled), r.ID)
	if err == nil {
		s.audit("update", "rule", fmt.Sprint(r.ID), "")
	}
	return err
}

func (s *Store) DeleteRule(id int64) error {
	var domain, dst, up string
	_ = s.db.QueryRow(`SELECT domain, dst_ip, uplink_name FROM rules WHERE id=?`, id).Scan(&domain, &dst, &up)
	_, err := s.db.Exec(`DELETE FROM rules WHERE id=?`, id)
	if err == nil {
		s.audit("delete", "rule", fmt.Sprint(id), domain+"/"+dst+" -> "+up)
	}
	return err
}

func (s *Store) GetSetting(key string) (string, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&val)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return val, err
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, key, value)
	return err
}

type AuditEntry struct {
	ID        int64  `json:"id"`
	Action    string `json:"action"`
	Entity    string `json:"entity"`
	EntityID  string `json:"entity_id"`
	Details   string `json:"details"`
	CreatedAt string `json:"created_at"`
}

// ListAudit returns the newest entries of the in-memory audit log.
func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	out := make([]AuditEntry, 0, min(limit, len(s.auditLog)))
	for i := len(s.auditLog) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, s.auditLog[i])
	}
	return out, nil
}

// LogAudit records an admin action that is not a row change (e.g. password).
func (s *Store) LogAudit(action, entity, entityID, details string) error {
	s.audit(action, entity, entityID, details)
	return nil
}

// audit appends to the RAM ring buffer (never to SQLite, see Store).
func (s *Store) audit(action, entity, entityID, details string) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	s.auditSeq++
	s.auditLog = append(s.auditLog, AuditEntry{ID: s.auditSeq, Action: action, Entity: entity, EntityID: entityID,
		Details: details, CreatedAt: time.Now().UTC().Format("2006-01-02 15:04:05")})
	if n := len(s.auditLog); n > auditMax {
		s.auditLog = append(s.auditLog[:0:0], s.auditLog[n-auditMax:]...)
	}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) HasUplinks() bool {
	var count int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM uplinks`).Scan(&count)
	return count > 0
}

func (s *Store) UplinkCount() int {
	var count int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM uplinks`).Scan(&count)
	return count
}

func (s *Store) LastActivity() string {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if n := len(s.auditLog); n > 0 {
		return s.auditLog[n-1].CreatedAt
	}
	return time.Now().UTC().Format("2006-01-02 15:04:05")
}

type Snapshot struct {
	Uplinks  []UplinkRow       `json:"uplinks"`
	Rules    []RuleRow         `json:"rules"`
	Settings map[string]string `json:"settings"`
	// Lists and DHCPStatic are nil in snapshots of older versions; importing
	// such a snapshot leaves the current lists and assignments alone.
	Lists      []ListRow     `json:"lists,omitempty"`
	DHCPStatic []dhcp.Static `json:"dhcp_static,omitempty"`
}

func (s *Store) ExportSnapshot() (*Snapshot, error) {
	ups, err := s.ListUplinks()
	if err != nil {
		return nil, err
	}
	rules, err := s.ListRules()
	if err != nil {
		return nil, err
	}
	settings := map[string]string{}
	rows, err := s.db.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		if k == "admin_password_hash" {
			continue
		}
		settings[k] = v
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	lists, err := s.ListLists()
	if err != nil {
		return nil, err
	}
	statics, err := s.ListStatics()
	if err != nil {
		return nil, err
	}
	if lists == nil {
		lists = []ListRow{}
	}
	if statics == nil {
		statics = []dhcp.Static{}
	}
	return &Snapshot{Uplinks: ups, Rules: rules, Settings: settings, Lists: lists, DHCPStatic: statics}, nil
}

func (s *Store) ImportSnapshot(snap *Snapshot) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM rules`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM uplinks`); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for i := range snap.Uplinks {
		u := snap.Uplinks[i]
		u.ID = 0
		if _, err := s.CreateUplink(&u); err != nil {
			return err
		}
	}
	for i := range snap.Rules {
		r := snap.Rules[i]
		r.ID = 0
		if _, err := s.CreateRule(&r); err != nil {
			return err
		}
	}
	for k, v := range snap.Settings {
		if k == "admin_password_hash" {
			continue
		}
		if err := s.SetSetting(k, v); err != nil {
			return err
		}
	}
	if snap.Lists != nil {
		cur, err := s.ListLists()
		if err != nil {
			return err
		}
		for _, l := range cur {
			if err := s.DeleteList(l.ID); err != nil {
				return err
			}
		}
		for i := range snap.Lists {
			l := snap.Lists[i]
			l.ID = 0
			if _, err := s.CreateList(&l); err != nil {
				return fmt.Errorf("list %q: %w", l.Name, err)
			}
		}
	}
	if snap.DHCPStatic != nil {
		cur, err := s.ListStatics()
		if err != nil {
			return err
		}
		for _, st := range cur {
			if err := s.DeleteStatic(st.MAC); err != nil {
				return err
			}
		}
		for _, st := range snap.DHCPStatic {
			if err := s.SaveStatic(st); err != nil {
				return err
			}
		}
	}
	return nil
}

func SnapshotJSON(snap *Snapshot) ([]byte, error) {
	return json.Marshal(snap)
}

func ParseSnapshot(data []byte) (*Snapshot, error) {
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

func (s *Store) PutSession(tokenHash string, expiresUnix int64) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO sessions (token_hash, expires_at) VALUES (?, ?)`,
		tokenHash, expiresUnix)
	return err
}

func (s *Store) GetSessionExpiry(tokenHash string) (int64, bool) {
	var exp int64
	err := s.db.QueryRow(`SELECT expires_at FROM sessions WHERE token_hash=?`, tokenHash).Scan(&exp)
	if err != nil {
		return 0, false
	}
	return exp, true
}

func (s *Store) DeleteSession(tokenHash string) {
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash=?`, tokenHash)
}

func (s *Store) DeleteAllSessions() {
	_, _ = s.db.Exec(`DELETE FROM sessions`)
}

func (s *Store) DeleteExpiredSessions(nowUnix int64) {
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, nowUnix)
}

// SetSecret stores a secret setting encrypted with the master key (like the
// uplink configurations); "" removes it.
func (s *Store) SetSecret(key, value string) error {
	if value == "" {
		_, err := s.db.Exec(`DELETE FROM settings WHERE key=?`, "secret:"+key)
		return err
	}
	sealed, err := s.sealConf(value)
	if err != nil {
		return err
	}
	return s.SetSetting("secret:"+key, sealed)
}

// InitSecret stores value unless the secret exists already and returns the one
// in force. The shell commands and the running service share the database: with
// a read and a write in two steps each could create its own.
func (s *Store) InitSecret(key, value string) (string, error) {
	sealed, err := s.sealConf(value)
	if err != nil {
		return "", err
	}
	if _, err := s.db.Exec(`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at WHERE settings.value=''`, "secret:"+key, sealed); err != nil {
		return "", err
	}
	return s.GetSecret(key)
}

// GetSecret reads a secret setting ("" if unset).
func (s *Store) GetSecret(key string) (string, error) {
	v, err := s.GetSetting("secret:" + key)
	if err != nil || v == "" {
		return "", err
	}
	return s.unsealConf(v)
}
