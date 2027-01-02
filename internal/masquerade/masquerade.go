// Package masquerade is the ordinary website that everyone without a login
// sees on the camouflaged servers (HTTP/3 access, obfuscation relay).
package masquerade

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
)

// The masquerade must not give MPVPN away: no product name anywhere, error
// pages and headers like an ordinary nginx (or the operator's own page), no
// directory listings, and the same answers whether someone tries a login or
// just browses.

// Site describes the website.
type Site struct {
	// Source is a directory or the URL of a website; empty = built-in page.
	Source string
	// ErrorPage is an HTML file shown for every error ({{status}} is replaced).
	ErrorPage string
	// ServerHeader is sent as "Server:" (default "nginx", "-" = none).
	ServerHeader string
	// Name is used in log lines.
	Name string
}

// WithHeader adds the Server header to h.
func (s *Site) WithHeader(h http.Handler) http.Handler {
	v := s.ServerHeader
	if v == "" {
		v = "nginx"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v != "-" {
			w.Header().Set("Server", v)
		}
		h.ServeHTTP(w, r)
	})
}

// Handler builds what everyone without a login gets.
func (s *Site) Handler() http.Handler {
	m := strings.TrimSpace(s.Source)
	if strings.HasPrefix(m, "http://") || strings.HasPrefix(m, "https://") {
		if u, err := url.Parse(m); err == nil && u.Host != "" {
			// a real website: its own headers, pages and errors pass through
			return &httputil.ReverseProxy{
				Rewrite: func(pr *httputil.ProxyRequest) {
					pr.SetURL(u)
					pr.Out.Host = u.Host
					pr.Out.Header.Del("X-Forwarded-For")
				},
				ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
				ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
					s.errorPage(w, http.StatusBadGateway)
				},
			}
		}
		slog.Warn(s.Name+": masquerade URL invalid – using the built-in page", "masquerade", m)
	} else if m != "" {
		if st, err := os.Stat(m); err == nil && st.IsDir() {
			return s.WithHeader(s.staticDir(m))
		}
		slog.Warn(s.Name+": masquerade directory not found – using the built-in page", "masquerade", m)
	}
	return s.WithHeader(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.errorPage(w, http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			s.errorPage(w, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", strconv.Itoa(len(welcomePage)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(welcomePage))
		}
	}))
}

// staticDir serves files, never a directory listing; errors get the error page.
func (s *Site) staticDir(dir string) http.Handler {
	fs := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			s.errorPage(w, http.StatusMethodNotAllowed)
			return
		}
		p := path.Clean("/" + r.URL.Path)
		if strings.HasSuffix(r.URL.Path, "/") || p == "/" {
			if _, err := os.Stat(dir + p + "/index.html"); err != nil {
				s.errorPage(w, http.StatusNotFound)
				return
			}
		} else if st, err := os.Stat(dir + p); err != nil || st.IsDir() {
			s.errorPage(w, http.StatusNotFound)
			return
		}
		fs.ServeHTTP(&errorCatcher{ResponseWriter: w, s: s}, r)
	})
}

// errorCatcher replaces the body of error responses (Go's plain-text
// "404 page not found" would identify the software).
type errorCatcher struct {
	http.ResponseWriter
	s       *Site
	swallow bool
}

func (e *errorCatcher) WriteHeader(code int) {
	if code >= 400 {
		e.swallow = true
		e.ResponseWriter.Header().Del("X-Content-Type-Options")
		e.s.errorPage(e.ResponseWriter, code)
		return
	}
	e.ResponseWriter.WriteHeader(code)
}

func (e *errorCatcher) Write(b []byte) (int, error) {
	if e.swallow {
		return len(b), nil
	}
	return e.ResponseWriter.Write(b)
}

// errorPage writes the operator's page or an nginx-style one.
// Error answers with the site's error page.
func (s *Site) Error(w http.ResponseWriter, code int) { s.errorPage(w, code) }

func (s *Site) errorPage(w http.ResponseWriter, code int) {
	var body []byte
	if s.ErrorPage != "" {
		if b, err := os.ReadFile(s.ErrorPage); err == nil {
			body = bytes.ReplaceAll(b, []byte("{{status}}"), []byte(strconv.Itoa(code)))
		}
	}
	if body == nil {
		t := fmt.Sprintf("%d %s", code, http.StatusText(code))
		body = []byte("<html>\r\n<head><title>" + t + "</title></head>\r\n<body>\r\n<center><h1>" + t + "</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
	}
	h := w.Header()
	h.Del("Content-Length")
	h.Set("Content-Type", "text/html")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if code == http.StatusMethodNotAllowed {
		h.Set("Allow", "GET, HEAD")
	}
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

const welcomePage = `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto;
font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the nginx web server is successfully installed and
working. Further configuration is required.</p>

<p>For online documentation and support please refer to
<a href="http://nginx.org/">nginx.org</a>.<br/>
Commercial support is available at
<a href="http://nginx.com/">nginx.com</a>.</p>

<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`
