package web

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/backup"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// Backups: download an encrypted backup (passphrase or public keys), restore
// one, and automatic backups on the gateway (public keys only).

const settingBackupAuto = "backup_auto"

// makeBackup builds an encrypted backup of everything the admin UI manages
// plus the config file.
func (s *AdminServer) makeBackup(lock backup.Lock, comment string) ([]byte, error) {
	snap, err := s.store.ExportSnapshot()
	if err != nil {
		return nil, err
	}
	raw, err := store.SnapshotJSON(snap)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	m := backup.Manifest{
		Version: s.version, Host: host, Comment: comment,
		Counts: backup.Counts{Uplinks: len(snap.Uplinks), Rules: len(snap.Rules), Lists: len(snap.Lists), Settings: len(snap.Settings), Statics: len(snap.DHCPStatic)},
	}
	files := map[string][]byte{}
	if s.configPath != "" {
		if b, err := os.ReadFile(s.configPath); err == nil {
			files[filepath.Base(s.configPath)] = b
		}
	}
	return backup.Create(m, raw, files, lock)
}

func (s *AdminServer) loadBackupAuto() {
	if s.backups == nil {
		return
	}
	var a backup.Auto
	if v, _ := s.store.GetSetting(settingBackupAuto); v != "" {
		_ = json.Unmarshal([]byte(v), &a)
	}
	if err := a.Normalise(); err != nil {
		a.Enabled = false
	}
	s.backups.Set(a)
}

// Backups returns the scheduler of automatic backups (nil: not available).
func (s *AdminServer) Backups() *backup.Scheduler { return s.backups }

type backupReq struct {
	Passphrase string   `json:"passphrase"`
	Recipients []string `json:"recipients"`
	Comment    string   `json:"comment"`
	Store      bool     `json:"store"` // keep it on the gateway instead of downloading
}

// POST /api/backup – the encrypted backup as a file download.
func (s *AdminServer) handleBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req backupReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	data, err := s.makeBackup(backup.Lock{Passphrase: req.Passphrase, Recipients: req.Recipients}, strings.TrimSpace(req.Comment))
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !s.confirmPassword(w, r) {
		return
	}
	lock := "keys"
	if req.Passphrase != "" {
		lock = "passphrase"
	}
	name := backup.FileName(time.Now())
	if req.Store {
		if s.backups == nil {
			jsonError(w, "no backup folder on this gateway", http.StatusBadRequest)
			return
		}
		if err := os.MkdirAll(s.backups.Dir, 0o700); err == nil {
			err = os.WriteFile(filepath.Join(s.backups.Dir, name), data, 0o600)
		}
		if err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = s.store.LogAudit("backup", "backup", name, "stored, "+lock)
		jsonOK(w, map[string]any{"name": name, "size": len(data)})
		return
	}
	_ = s.store.LogAudit("backup", "backup", name, "download, "+lock)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

type restoreReq struct {
	Data       string `json:"data"` // base64 of the .age file
	File       string `json:"file"` // or a backup stored on the gateway
	Passphrase string `json:"passphrase"`
	Identity   string `json:"identity"`
	Confirm    bool   `json:"confirm"` // false: only check and describe it
}

// POST /api/backup/restore – check a backup (confirm=false) or restore it.
func (s *AdminServer) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req restoreReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid request (a backup can be at most 16 MB)", http.StatusBadRequest)
		return
	}
	var data []byte
	switch {
	case req.File != "":
		if s.backups == nil || !backup.ValidName(req.File) {
			jsonError(w, "unknown backup", http.StatusBadRequest)
			return
		}
		b, err := os.ReadFile(filepath.Join(s.backups.Dir, req.File))
		if err != nil {
			jsonError(w, "unknown backup", http.StatusNotFound)
			return
		}
		data = b
	case req.Data != "":
		b, err := base64.StdEncoding.DecodeString(req.Data)
		if err != nil {
			jsonError(w, "data: base64", http.StatusBadRequest)
			return
		}
		data = b
	default:
		jsonError(w, "choose a backup file", http.StatusBadRequest)
		return
	}
	c, err := backup.Open(data, req.Passphrase, req.Identity)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	snap, err := store.ParseSnapshot(c.Snapshot)
	if err != nil {
		jsonError(w, "snapshot: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !req.Confirm {
		jsonOK(w, map[string]any{"manifest": c.Manifest})
		return
	}
	if !s.confirmPassword(w, r) {
		return
	}
	if err := s.importSnapshot(snap); err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.store.LogAudit("restore", "backup", c.Manifest.Created.Format(time.RFC3339), c.Manifest.Host)
	s.loadBackupAuto()
	if s.dhcp != nil {
		if dc, err := s.store.DHCPConfig(); err == nil {
			_ = s.dhcpApply(dc)
		}
	}
	s.notifyChange()
	jsonOK(w, map[string]any{"status": "restored", "manifest": c.Manifest})
}

// GET/PUT /api/backup/auto – automatic backups and the stored files.
func (s *AdminServer) handleBackupAuto(w http.ResponseWriter, r *http.Request) {
	if s.backups == nil {
		jsonError(w, "automatic backups are not available", http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodGet:
		jsonOK(w, s.backups.Status())
	case http.MethodPut:
		var a backup.Auto
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil {
			jsonError(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if err := a.Normalise(); err != nil {
			jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		// A new key can open every later backup: same rule as a download.
		var cur backup.Auto
		if v, _ := s.store.GetSetting(settingBackupAuto); v != "" {
			_ = json.Unmarshal([]byte(v), &cur)
		}
		for _, rcpt := range a.Recipients {
			if !slices.Contains(cur.Recipients, rcpt) {
				if !s.confirmPassword(w, r) {
					return
				}
				break
			}
		}
		b, _ := json.Marshal(a)
		if err := s.store.SetSetting(settingBackupAuto, string(b)); err != nil {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.backups.Set(a)
		jsonOK(w, s.backups.Status())
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// POST /api/backup/run – an automatic backup now.
func (s *AdminServer) handleBackupRun(w http.ResponseWriter, r *http.Request) {
	if s.backups == nil || r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	fi, err := s.backups.RunNow("manual")
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.store.LogAudit("backup", "backup", fi.Name, "stored, keys")
	jsonOK(w, fi)
}

// GET/DELETE /api/backup/files/<name>
func (s *AdminServer) handleBackupFile(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/backup/files/")
	if s.backups == nil || !backup.ValidName(name) {
		jsonError(w, "unknown backup", http.StatusNotFound)
		return
	}
	p := filepath.Join(s.backups.Dir, name)
	switch r.Method {
	case http.MethodGet:
		b, err := os.ReadFile(p)
		if err != nil {
			jsonError(w, "unknown backup", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(b)
	case http.MethodDelete:
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			jsonError(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = s.store.LogAudit("delete", "backup", name, "")
		jsonOK(w, map[string]string{"status": "deleted"})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// POST /api/backup/keypair – a new post-quantum key pair. The private key is
// shown once and not kept on the gateway.
func (s *AdminServer) handleBackupKeypair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, rcpt, err := backup.NewKeyPair()
	if err != nil {
		jsonError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonOK(w, map[string]string{"identity": id, "recipient": rcpt})
}
