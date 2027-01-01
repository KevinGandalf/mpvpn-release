package web

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/backup"
	"github.com/KevinGandalf/mpvpn-Full/internal/dhcp"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
)

// A backup taken on one gateway restores uplinks, lists, settings and DHCP
// assignments on another; the admin password stays the one of the target.
func TestBackupRestoreRoundTrip(t *testing.T) {
	src := twoFAAdmin(t)
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(cfg, []byte("admin:\n  listen: :8443\n"), 0o600)
	src.configPath, src.version = cfg, "test"
	body, _ := json.Marshal(map[string]any{"name": "mullvad-fra", "conf": testWGQuick, "weight": 100, "enabled": true})
	if rr := call(t, src.handleUplinks, http.MethodPost, "/api/uplinks", string(body)); rr.Code != 200 {
		t.Fatalf("uplink: %s", rr.Body)
	}
	if _, err := src.store.CreateList(&store.ListRow{Name: "banking", UplinkName: "direct", Enabled: true, Domains: []string{"**.sparkasse.de"}}); err != nil {
		t.Fatal(err)
	}
	src.store.SaveStatic(dhcp.Static{MAC: "52:54:00:00:00:01", IP: "10.0.0.50", Hostname: "nas"})
	src.store.SetSetting("dns_direct", "https://dns.quad9.net/dns-query")

	if rr := call(t, src.handleBackup, http.MethodPost, "/api/backup", `{"passphrase":"short"}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("short passphrase: %d", rr.Code)
	}
	if rr := call(t, src.handleBackup, http.MethodPost, "/api/backup", `{}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("unencrypted backup: %d", rr.Code)
	}
	rr := callPw(t, src.handleBackup, http.MethodPost, "/api/backup", `{"passphrase":"a long passphrase 42"}`, adminPw)
	if rr.Code != 200 || !strings.Contains(rr.Header().Get("Content-Disposition"), "mpvpn-backup-") {
		t.Fatalf("backup: %d %s", rr.Code, rr.Body)
	}
	file := rr.Body.Bytes()
	if strings.Contains(string(file), "sparkasse") || strings.Contains(string(file), "PrivateKey") {
		t.Fatal("backup leaks plaintext")
	}

	dst := twoFAAdmin(t)
	keep, _ := dst.store.GetSetting("admin_password_hash")
	req, _ := json.Marshal(map[string]any{"data": base64.StdEncoding.EncodeToString(file), "passphrase": "wrong passphrase 42"})
	if rr := call(t, dst.handleBackupRestore, http.MethodPost, "/api/backup/restore", string(req)); rr.Code != http.StatusBadRequest {
		t.Fatalf("wrong passphrase: %d", rr.Code)
	}
	req, _ = json.Marshal(map[string]any{"data": base64.StdEncoding.EncodeToString(file), "passphrase": "a long passphrase 42"})
	rr = call(t, dst.handleBackupRestore, http.MethodPost, "/api/backup/restore", string(req))
	var pre struct{ Manifest backup.Manifest }
	json.Unmarshal(rr.Body.Bytes(), &pre)
	if rr.Code != 200 || pre.Manifest.Counts.Uplinks != 1 || pre.Manifest.Counts.Lists != 1 || pre.Manifest.Counts.Statics != 1 {
		t.Fatalf("preview: %d %s", rr.Code, rr.Body)
	}
	if ups, _ := dst.store.ListUplinks(); len(ups) != 0 {
		t.Fatal("preview changed data")
	}
	req, _ = json.Marshal(map[string]any{"data": base64.StdEncoding.EncodeToString(file), "passphrase": "a long passphrase 42", "confirm": true})
	if rr := call(t, dst.handleBackupRestore, http.MethodPost, "/api/backup/restore", string(req)); rr.Code != http.StatusForbidden {
		t.Fatalf("restore without the admin password: %d", rr.Code)
	}
	if rr := callPw(t, dst.handleBackupRestore, http.MethodPost, "/api/backup/restore", string(req), adminPw); rr.Code != 200 {
		t.Fatalf("restore: %d %s", rr.Code, rr.Body)
	}
	ups, _ := dst.store.ListUplinks()
	lists, _ := dst.store.ListLists()
	statics, _ := dst.store.ListStatics()
	v, _ := dst.store.GetSetting("dns_direct")
	pw, _ := dst.store.GetSetting("admin_password_hash")
	if len(ups) != 1 || ups[0].Conf == "" || len(lists) != 1 || lists[0].Domains[0] != "**.sparkasse.de" || len(statics) != 1 || v == "" || pw != keep {
		t.Fatalf("restored: ups=%d lists=%+v statics=%+v dns=%q pw=%q", len(ups), lists, statics, v, pw)
	}
}

func TestAutomaticBackupsNeedKeys(t *testing.T) {
	s := twoFAAdmin(t)
	s.backups = backup.NewScheduler(t.TempDir(), s.makeBackup)
	if rr := call(t, s.handleBackupAuto, http.MethodPut, "/api/backup/auto", `{"enabled":true}`); rr.Code != http.StatusBadRequest {
		t.Fatalf("no key: %d", rr.Code)
	}
	rr := call(t, s.handleBackupKeypair, http.MethodPost, "/api/backup/keypair", "")
	var kp struct{ Identity, Recipient string }
	json.Unmarshal(rr.Body.Bytes(), &kp)
	body, _ := json.Marshal(map[string]any{"enabled": true, "hour": 3, "keep": 3, "recipients": []string{kp.Recipient}})
	if rr := call(t, s.handleBackupAuto, http.MethodPut, "/api/backup/auto", string(body)); rr.Code != http.StatusForbidden {
		t.Fatalf("new key without the admin password: %d", rr.Code)
	}
	if rr := callPw(t, s.handleBackupAuto, http.MethodPut, "/api/backup/auto", string(body), adminPw); rr.Code != 200 {
		t.Fatalf("auto: %d %s", rr.Code, rr.Body)
	}
	rr = call(t, s.handleBackupRun, http.MethodPost, "/api/backup/run", "")
	var fi backup.FileInfo
	json.Unmarshal(rr.Body.Bytes(), &fi)
	if rr.Code != 200 || !backup.ValidName(fi.Name) {
		t.Fatalf("run: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleBackupFile, http.MethodGet, "/api/backup/files/../../etc/passwd", ""); rr.Code != http.StatusNotFound {
		t.Fatalf("path traversal: %d", rr.Code)
	}
	req, _ := json.Marshal(map[string]any{"file": fi.Name, "identity": kp.Identity})
	if rr := call(t, s.handleBackupRestore, http.MethodPost, "/api/backup/restore", string(req)); rr.Code != 200 {
		t.Fatalf("open stored backup with the private key: %d %s", rr.Code, rr.Body)
	}
	if rr := call(t, s.handleBackupFile, http.MethodDelete, "/api/backup/files/"+fi.Name, ""); rr.Code != 200 || len(s.backups.List()) != 0 {
		t.Fatalf("delete: %d", rr.Code)
	}
}
