package presets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultURL is the raw base URL of the central template repository.
const DefaultURL = "https://raw.githubusercontent.com/KevinGandalf/mpvpn-lists/main/"

// Remote keeps the template set in sync with the central repository.
//
// A fetch reads index.yaml and every template file it names, checks them
// exactly like the built-in copy and installs the set only if all of it is
// valid. The raw files of the last good fetch are cached on disk, so after a
// restart without internet the last known version is used instead of the
// built-in one. A broken or unreachable repository never removes templates
// that are in use.
type Remote struct {
	URL       string
	Interval  time.Duration
	CachePath string
	Client    *http.Client
	// OnChange is called after a new set was installed.
	OnChange func()

	mu      sync.Mutex
	lastErr string
	lastTry time.Time
}

type cacheFile struct {
	URL       string            `json:"url"`
	FetchedAt string            `json:"fetched_at"`
	Files     map[string]string `json:"files"`
}

// Status is shown in the admin UI.
type Status struct {
	Source    string `json:"source"`
	Version   string `json:"version"`
	FetchedAt string `json:"fetched_at,omitempty"`
	URL       string `json:"url"`
	LastError string `json:"last_error,omitempty"`
	LastTry   string `json:"last_try,omitempty"`
	Templates int    `json:"templates"`
	Services  int    `json:"services"`
}

// Status reports where the templates in use come from.
func (r *Remote) Status() Status {
	s := Current()
	r.mu.Lock()
	defer r.mu.Unlock()
	st := Status{Source: s.Source, Version: s.Version, FetchedAt: s.FetchedAt, URL: r.URL, LastError: r.lastErr, Templates: len(s.Templates), Services: len(s.services)}
	if !r.lastTry.IsZero() {
		st.LastTry = r.lastTry.UTC().Format(time.RFC3339)
	}
	return st
}

// LoadCache installs the cached set of an earlier fetch, if there is one.
func (r *Remote) LoadCache() {
	if r.CachePath == "" {
		return
	}
	b, err := os.ReadFile(r.CachePath)
	if err != nil {
		return
	}
	var c cacheFile
	if err := json.Unmarshal(b, &c); err != nil || len(c.Files) == 0 {
		slog.Warn("split dns templates: cache unreadable, using built-in", "path", r.CachePath, "error", err)
		return
	}
	set, err := load(func(name string) ([]byte, error) {
		v, ok := c.Files[name]
		if !ok {
			return nil, os.ErrNotExist
		}
		return []byte(v), nil
	})
	if err != nil {
		slog.Warn("split dns templates: cache invalid, using built-in", "error", err)
		return
	}
	set.Source = "cache"
	set.FetchedAt = c.FetchedAt
	install(set)
	slog.Info("split dns templates: loaded cached version", "version", set.Version, "fetched_at", c.FetchedAt)
}

// Run fetches once after delay and then every Interval until ctx ends.
func (r *Remote) Run(ctx context.Context, delay time.Duration) {
	t := time.NewTimer(delay)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if _, err := r.Refresh(ctx); err != nil {
			slog.Warn("split dns templates: refresh failed, keeping current version", "url", r.URL, "error", err)
		}
		iv := r.Interval
		if iv <= 0 {
			iv = 24 * time.Hour
		}
		t.Reset(iv)
	}
}

// Refresh fetches the repository now. It reports whether a new version was
// installed.
func (r *Remote) Refresh(ctx context.Context) (bool, error) {
	files, set, err := r.fetch(ctx)
	r.mu.Lock()
	r.lastTry = time.Now()
	if err != nil {
		r.lastErr = err.Error()
	} else {
		r.lastErr = ""
	}
	r.mu.Unlock()
	if err != nil {
		return false, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	set.Source = r.URL
	set.FetchedAt = now
	changed := digest(Current()) != digest(set)
	install(set) // also refreshes source/fetched_at when unchanged
	r.saveCache(files, now)
	if changed {
		slog.Info("split dns templates: new version installed", "version", set.Version, "templates", len(set.Templates), "services", len(set.services))
		if r.OnChange != nil {
			r.OnChange()
		}
	}
	return changed, nil
}

func (r *Remote) fetch(ctx context.Context) (map[string]string, *Set, error) {
	base := strings.TrimSpace(r.URL)
	if base == "" {
		return nil, nil, errors.New("no template URL configured")
	}
	if !strings.HasPrefix(base, "https://") {
		return nil, nil, fmt.Errorf("template URL must be https: %s", base)
	}
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	client := r.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	files := map[string]string{}
	set, err := load(func(name string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+name, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "mpvpn-templates")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxFileBytes+1))
		if err != nil {
			return nil, err
		}
		if len(b) > maxFileBytes {
			return nil, fmt.Errorf("larger than %d bytes", maxFileBytes)
		}
		files[name] = string(b)
		return b, nil
	})
	if err != nil {
		return nil, nil, err
	}
	return files, set, nil
}

func (r *Remote) saveCache(files map[string]string, at string) {
	if r.CachePath == "" {
		return
	}
	b, err := json.Marshal(cacheFile{URL: r.URL, FetchedAt: at, Files: files})
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(r.CachePath), 0o700)
	tmp := r.CachePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, r.CachePath)
	}
}

// digest identifies the content of a set (not where or when it came from).
func digest(s *Set) string {
	if s == nil {
		return ""
	}
	h := sha256.New()
	ts := append([]Template(nil), s.Templates...)
	sort.Slice(ts, func(i, j int) bool { return ts[i].ID < ts[j].ID })
	b, _ := json.Marshal(struct {
		V string
		T []Template
		A map[string][]string
	}{s.Version, ts, s.Aliases})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
