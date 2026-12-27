package build

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// mirror serves files as an Alpine mirror; other paths are 404.
func mirror(t *testing.T, files map[string]string) string {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(b))
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func release(v string) string {
	return "---\n-\n  title: \"Standard\"\n  flavor: alpine-standard\n  version: 9.9.9\n-\n  title: \"Mini root filesystem\"\n  flavor: alpine-minirootfs\n  version: " + v + "\n"
}

func index(t *testing.T, s string) string {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	if err := w.WriteHeader(&tar.Header{Name: "APKINDEX", Mode: 0o644, Size: int64(len(s))}); err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	_ = z.Close()
	return b.String()
}

func run(t *testing.T, url string, args ...string) (string, int) {
	c := exec.Command("bash", append([]string{"alpine.sh"}, args...)...)
	c.Env = append(os.Environ(), "MIRROR="+url, "ARCH=x86_64", "no_proxy=127.0.0.1", "NO_PROXY=127.0.0.1")
	out, err := c.Output()
	var e *exec.ExitError
	if err != nil && !errors.As(err, &e) {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out)), c.ProcessState.ExitCode()
}

func TestNewest(t *testing.T) {
	const f = "/releases/x86_64/latest-releases.yaml"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
		code  int
	}{
		{"link is current", map[string]string{"latest-stable" + f: release("3.25.1")}, "v3.25", 0},
		{"link lags behind", map[string]string{"latest-stable" + f: release("3.25.4"), "v3.26" + f: release("3.26.1"), "v3.27" + f: release("3.27.0")}, "v3.27", 0},
		{"release candidate", map[string]string{"latest-stable" + f: release("3.25.4"), "v3.26" + f: release("3.26.0_rc2")}, "v3.25", 0},
		{"nothing there", nil, "", 1},
	} {
		if out, code := run(t, mirror(t, c.files), "newest"); out != c.want || code != c.code {
			t.Errorf("%s: %q, exit %d", c.name, out, code)
		}
	}
	if out, code := run(t, "http://127.0.0.1:1", "newest"); out != "" || code != 1 {
		t.Errorf("mirror down: %q, exit %d", out, code)
	}
}

func TestCompare(t *testing.T) {
	url := mirror(t, map[string]string{
		"latest-stable/releases/x86_64/latest-releases.yaml": release("3.25.1"),
		"v3.25/main/x86_64/APKINDEX.tar.gz":                  index(t, "C:Q1x\nP:musl\nV:1.2.6-r1\n\nP:openssl\nV:3.5.9-r2\nD:so:musl\n"),
		"v3.25/community/x86_64/APKINDEX.tar.gz":             index(t, "P:tailscale\nV:1.98.0-r0\n\n"),
		"v3.24/main/x86_64/APKINDEX.tar.gz":                  "not an archive",
	})
	for _, c := range []struct {
		name, list, branch, want string
		code                     int
	}{
		{"current", "musl 1.2.6-r1\nopenssl 3.5.9-r2\ntailscale 1.98.0-r0\n", "", "", 0},
		{"outdated and gone", "musl 1.2.6-r1\nopenssl 3.5.9-r1\nold 1-r0\n", "v3.25", "openssl 3.5.9-r1 -> 3.5.9-r2\nold 1-r0 -> (gone)", 10},
		{"empty list", "", "", "", 1},
		{"broken index", "musl 1.2.6-r1\n", "v3.24", "", 1},
		{"no such branch", "musl 1.2.6-r1\n", "v3.20", "", 1},
	} {
		p := filepath.Join(t.TempDir(), "packages.txt")
		if err := os.WriteFile(p, []byte(c.list), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, code := run(t, url, "compare", p, c.branch); out != c.want || code != c.code {
			t.Errorf("%s: %q, exit %d", c.name, out, code)
		}
	}
}

func TestDiff(t *testing.T) {
	d := t.TempDir()
	a, b := filepath.Join(d, "a"), filepath.Join(d, "b")
	_ = os.WriteFile(a, []byte("musl 1-r0\nopenssl 1-r0\ngone 1-r0\n"), 0o644)
	_ = os.WriteFile(b, []byte("musl 1-r0\nopenssl 1-r1\nadded 1-r0\n"), 0o644)
	if out, _ := run(t, "", "diff", a, b); out != "Alpine packages updated (1): openssl 1-r1" {
		t.Error(out)
	}
	if out, code := run(t, "", "diff", b, b); out != "" || code != 0 {
		t.Error(out, code)
	}
}
