package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/KevinGandalf/mpvpn-win/internal/core/update"
)

func TestUpdate(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	defer update.UseReleaseKey(base64.StdEncoding.EncodeToString(pub))()
	files := map[string]string{}
	publish := func(version, image, exe string) {
		sum := sha256.Sum256([]byte(exe))
		m := fmt.Sprintf(`{"version":%q,"changelog":"- neu","image":{%q:"Setup.exe"},"files":{"Setup.exe":{"sha256":%q,"size":%d}}}`, version, image, hex.EncodeToString(sum[:]), len(exe))
		files["manifest.json"], files["Setup.exe"] = m, exe
		files["manifest.json.sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(m)))
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f, ok := files[strings.TrimPrefix(r.URL.Path, "/")]; ok {
			fmt.Fprint(w, f)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	u := New("2026.12.29.5", t.TempDir(), nil)
	u.url, u.client = srv.URL, srv.Client()
	started := ""
	u.Install = func(f string) error { b, _ := os.ReadFile(f); started = string(b); return nil }
	ctx := context.Background()

	if u.Check(ctx) == nil || u.State().Error == "" {
		t.Error("nothing published, no error")
	}
	publish("2026.12.29.5", "windows", "alt")
	if err := u.Check(ctx); err != nil || u.State().Available || u.State().Error != "" {
		t.Errorf("same version: %v %+v", err, u.State())
	}
	if u.Apply(ctx) == nil || started != "" {
		t.Error("installed the same version")
	}
	publish("2026.12.30.10", "windows", "neu")
	if err := u.Check(ctx); err != nil || !u.State().Available || u.State().Changelog != "- neu" {
		t.Fatalf("%v %+v", err, u.State())
	}
	files["Setup.exe"] = "bös"
	if u.Apply(ctx) == nil || started != "" {
		t.Error("changed installer accepted")
	}
	files["Setup.exe"] = "neu plus Anhang"
	if u.Apply(ctx) == nil || started != "" {
		t.Error("longer installer accepted")
	}
	files["Setup.exe"] = "neu"
	if err := u.Apply(ctx); err != nil || started != "neu" {
		t.Errorf("%v, started %q", err, started)
	}
	publish("2026.12.31.1", "iso", "Linux") // MPVPN's own manifest
	if u.Check(ctx) == nil {
		t.Error("manifest without an installer for Windows accepted")
	}
	publish("2026.12.31.1", "windows", "x")
	files["manifest.json"] = strings.Replace(files["manifest.json"], "31.1", "31.2", 1)
	if u.Apply(ctx) == nil || started != "neu" {
		t.Error("changed manifest accepted")
	}
}
