package presets

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// repo serves the built-in files, with replacements, like raw.githubusercontent.com.
type repo struct {
	mu    sync.Mutex
	files map[string]string
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	r := &repo{files: map[string]string{}}
	err := fs.WalkDir(builtinFS, "builtin", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(builtinFS, p)
		r.files[strings.TrimPrefix(p, "builtin/")] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *repo) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.files[strings.TrimPrefix(req.URL.Path, "/")]
	if !ok {
		http.NotFound(w, req)
		return
	}
	w.Write([]byte(b))
}

func (r *repo) set(name, content string) {
	r.mu.Lock()
	r.files[name] = content
	r.mu.Unlock()
}

func restoreBuiltin(t *testing.T) {
	t.Cleanup(func() {
		s, _ := loadFS(builtinFS, "builtin")
		s.Source = "builtin"
		install(s)
	})
}

func TestRemoteRefreshInstallsAndCaches(t *testing.T) {
	restoreBuiltin(t)
	rp := newRepo(t)
	srv := httptest.NewTLSServer(rp)
	defer srv.Close()
	cache := filepath.Join(t.TempDir(), "tpl.json")
	changes := 0
	r := &Remote{URL: srv.URL + "/", CachePath: cache, Client: srv.Client(), OnChange: func() { changes++ }}

	// Same content as built in: installed (source changes), no OnChange.
	if changed, err := r.Refresh(context.Background()); err != nil || changed {
		t.Fatalf("first refresh: changed=%v err=%v", changed, err)
	}
	if Current().Source != r.URL {
		t.Fatalf("source = %q", Current().Source)
	}

	// The repository adds a domain to Netflix.
	st := rp.files["templates/streaming-us.yaml"]
	if !strings.Contains(st, "    - '**.nflxvideo.net'\n") {
		t.Fatal("test fixture: streaming-us.yaml layout changed")
	}
	rp.set("templates/streaming-us.yaml", strings.Replace(st, "    - '**.nflxvideo.net'\n", "    - '**.nflxvideo.net'\n    - '**.netflix-new.example'\n", 1))
	g := Generation()
	if changed, err := r.Refresh(context.Background()); err != nil || !changed || changes != 1 {
		t.Fatalf("second refresh: changed=%v err=%v changes=%d", changed, err, changes)
	}
	if Generation() == g {
		t.Fatal("generation not bumped")
	}
	if sv, _ := LookupService("streaming-us/netflix"); !contains(sv.Domains, "**.netflix-new.example") {
		t.Fatalf("new domain missing: %v", sv.Domains)
	}

	// A broken repository keeps the current set.
	rp.set("templates/streaming-us.yaml", "id: streaming-us\nservices: [{id: x, name: X, domains: ['https://bad']}]\n")
	if _, err := r.Refresh(context.Background()); err == nil {
		t.Fatal("invalid repository accepted")
	}
	if sv, _ := LookupService("streaming-us/netflix"); !contains(sv.Domains, "**.netflix-new.example") {
		t.Fatal("invalid repository replaced the working set")
	}
	if r.Status().LastError == "" {
		t.Fatal("error not reported in status")
	}

	// After a restart (built-in again) the cache brings the last good set back.
	s, _ := loadFS(builtinFS, "builtin")
	install(s)
	(&Remote{URL: r.URL, CachePath: cache}).LoadCache()
	if sv, _ := LookupService("streaming-us/netflix"); !contains(sv.Domains, "**.netflix-new.example") || Current().Source != "cache" {
		t.Fatal("cache not loaded")
	}
}

func TestRemoteNeedsHTTPS(t *testing.T) {
	restoreBuiltin(t)
	if _, err := (&Remote{URL: "http://example.com/"}).Refresh(context.Background()); err == nil {
		t.Fatal("plain http accepted")
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
