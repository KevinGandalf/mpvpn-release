package tgproxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base32"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Web is the server side of Telegram's WEB proxy type: the app opens a small
// page under a secret path of the camouflage website and tunnels its
// connections through HTTPS requests of that page. Anyone without a valid
// credential gets the camouflage website, whatever path they try.

const (
	bootstrapLife          = 2 * time.Minute
	maxBootstraps          = 32 // per access; the oldest goes first
	maxAccessSessions      = 8  // per access; the longest silent goes first
	maxSessions            = 64
	bodyTimeout            = 30 * time.Second
	kindBootstrap     byte = 1
	kindSession       byte = 2
)

//go:embed bridge.html
var bridgePage []byte

var b64 = base64.RawURLEncoding

// SecretLen is the length of an access key.
const SecretLen = 16

// Access is one person's permission to use the WEB side.
type Access struct {
	Name    string
	Key     []byte
	Expires time.Time // zero: never
}

type access struct {
	name     string
	key      []byte
	expires  time.Time
	bridge   string
	up, down atomic.Int64
	seen     atomic.Int64 // unix time
}

func (a *access) valid() bool { return a.expires.IsZero() || time.Now().Before(a.expires) }

// WebOptions are the settings in force.
type WebOptions struct {
	Enabled bool
	Host    string // domain of the camouflage website
	Path    string // secret base path, see NewPath
	Access  []Access
	Idle    time.Duration
	Pool    string // the tunnel choice; a change ends running sessions
}

// Web is the WEB side.
type Web struct {
	dial Dial
	mac  []byte
	opts atomic.Pointer[WebOptions]

	queued  atomic.Int64 // bytes received for Telegram, all sessions
	streams atomic.Int64
	refused atomic.Int64

	mu       sync.Mutex
	access   []*access
	boots    map[string]*bootstrap
	bootList []*bootstrap
	sessions map[string]*session
}

type bootstrap struct {
	token   string
	a       *access
	expires time.Time
	s       *session // created with it
}

// NewWeb creates the server side (off).
func NewWeb(d Dial) *Web {
	w := &Web{dial: d, mac: make([]byte, 32), boots: map[string]*bootstrap{}, sessions: map[string]*session{}}
	_, _ = rand.Read(w.mac)
	w.opts.Store(&WebOptions{})
	return w
}

// NewPath makes a random base path.
func NewPath() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	return strings.ToLower(base32.StdEncoding.EncodeToString(b))
}

var pathRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{7,63}$`)

// ValidPath: usable as base path (one segment, long enough not to be guessed).
func ValidPath(p string) bool { return pathRE.MatchString(p) }

// Bridge is the credential an app derives from key, host and path.
func Bridge(key []byte, host, path string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("tdesktop-web-proxy-bridge-v2\n" + host + "\n" + path))
	return b64.EncodeToString(m.Sum(nil))
}

// WebLink is the link that sets up the proxy in Telegram.
func WebLink(host, path string, key []byte) string {
	return "tg://webproxy?server=" + host + "%2F" + path + "&secret=" + b64.EncodeToString(append([]byte{0x70}, key...))
}

// SocksLink is the same for the SOCKS5 side.
func SocksLink(server string, port int) string {
	return "tg://socks?server=" + server + "&port=" + strconv.Itoa(port)
}

// Apply brings the server to o. Sessions of removed or changed accesses end.
func (w *Web) Apply(o WebOptions) {
	o.Host = strings.ToLower(o.Host)
	old := w.opts.Load()
	w.mu.Lock()
	var list []*access
	for _, n := range o.Access {
		if !o.Enabled || len(n.Key) != SecretLen {
			continue
		}
		var a *access
		for _, p := range w.access {
			if p.name == n.Name && bytes.Equal(p.key, n.Key) && p.expires.Equal(n.Expires) {
				a = p
			}
		}
		if a == nil {
			a = &access{name: n.Name, key: slices.Clone(n.Key), expires: n.Expires}
		} else if old.Host != o.Host || old.Path != o.Path {
			b := &access{name: a.name, key: a.key, expires: a.expires}
			b.up.Store(a.up.Load())
			b.down.Store(a.down.Load())
			b.seen.Store(a.seen.Load())
			a = b
		}
		a.bridge = Bridge(a.key, o.Host, o.Path)
		list = append(list, a)
	}
	w.access = list
	w.opts.Store(&o)
	w.bootList = slices.DeleteFunc(w.bootList, func(b *bootstrap) bool {
		gone := !slices.Contains(list, b.a)
		if gone {
			delete(w.boots, b.token)
		}
		return gone
	})
	var end []*session
	for _, s := range w.sessions {
		if !slices.Contains(list, s.a) || old.Pool != o.Pool {
			end = append(end, s)
		}
	}
	w.mu.Unlock()
	for _, s := range end {
		s.close()
	}
}

// Close ends everything.
func (w *Web) Close() { w.Apply(WebOptions{}) }

func (w *Web) forget(s *session) {
	w.mu.Lock()
	delete(w.sessions, s.token)
	w.mu.Unlock()
}

// Tokens carry their own proof of origin, so that a real but useless one is
// told apart from a guess and never reaches the website behind.
func (w *Web) newToken(kind byte) string {
	b := make([]byte, 16, 32)
	_, _ = rand.Read(b)
	return b64.EncodeToString(append(b, w.tokenMAC(kind, b)...))
}

func (w *Web) tokenMAC(kind byte, nonce []byte) []byte {
	m := hmac.New(sha256.New, w.mac)
	m.Write([]byte{kind})
	m.Write(nonce)
	return m.Sum(nil)[:16]
}

// tokenKind is 0 for anything not issued here.
func (w *Web) tokenKind(t string) byte {
	b, err := b64.Strict().DecodeString(t)
	if err != nil || len(b) != 32 {
		return 0
	}
	for _, k := range []byte{kindBootstrap, kindSession} {
		if hmac.Equal(b[16:], w.tokenMAC(k, b[:16])) {
			return k
		}
	}
	return 0
}

func (w *Web) byBridge(v string) (hit *access) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, a := range w.access {
		if subtle.ConstantTimeCompare([]byte(a.bridge), []byte(v)) == 1 {
			hit = a
		}
	}
	return hit
}

// Handler puts the proxy in front of the website: site gets everything
// without a valid credential, notFound answers valid ones used wrongly.
func (w *Web) Handler(site http.Handler, notFound http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		o := w.opts.Load()
		if !o.Enabled {
			site.ServeHTTP(rw, r)
			return
		}
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		rest, ours := strings.CutPrefix(r.URL.Path, "/"+o.Path+"/")
		ours = ours && strings.EqualFold(host, o.Host)
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if kind := w.tokenKind(token); kind != 0 {
			rw.Header().Set("Cache-Control", "no-store")
			if !ours || r.URL.RawQuery != "" || !w.api(rw, r, rest, token, kind) {
				w.refused.Add(1)
				notFound(rw, r)
			}
			return
		}
		if v := r.URL.Query().Get("bridge"); len(v) == 43 {
			if a := w.byBridge(v); a != nil {
				rw.Header().Set("Cache-Control", "no-store")
				if !ours || rest != "" || r.Method != http.MethodGet || r.URL.RawQuery != "bridge="+v || !a.valid() {
					w.refused.Add(1)
					notFound(rw, r)
					return
				}
				w.page(rw, a, o)
				return
			}
		}
		site.ServeHTTP(rw, r)
	})
}

const permissions = "accelerometer=(), autoplay=(), camera=(), clipboard-read=(), clipboard-write=(), display-capture=(), fullscreen=(), geolocation=(), gyroscope=(), hid=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), screen-wake-lock=(), serial=(), usb=()"

func (w *Web) page(rw http.ResponseWriter, a *access, o *WebOptions) {
	b := &bootstrap{token: w.newToken(kindBootstrap), a: a, expires: time.Now().Add(bootstrapLife)}
	w.mu.Lock()
	if !slices.Contains(w.access, a) { // removed just now
		b.expires = time.Time{}
	}
	n := 0
	for _, x := range w.bootList {
		if x.a == a {
			n++
		}
	}
	w.bootList = slices.DeleteFunc(w.bootList, func(x *bootstrap) bool {
		old := time.Now().After(x.expires)
		if !old && x.a == a && n >= maxBootstraps {
			old = true
			n--
		}
		if old {
			delete(w.boots, x.token)
		}
		return old
	})
	w.boots[b.token] = b
	w.bootList = append(w.bootList, b)
	w.mu.Unlock()

	nb := make([]byte, 16)
	_, _ = rand.Read(nb)
	nonce := b64.EncodeToString(nb)
	body := bytes.NewBuffer(nil)
	_, _ = strings.NewReplacer("{{nonce}}", nonce, "{{base}}", "/"+o.Path, "{{boot}}", b.token).WriteString(body, string(bridgePage))
	h := rw.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(body.Len()))
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; connect-src 'self'; form-action 'none'; frame-ancestors http://127.0.0.1:*; script-src 'nonce-"+nonce+"'; sandbox allow-same-origin allow-scripts")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-DNS-Prefetch-Control", "off")
	h.Set("Permissions-Policy", permissions)
	_, _ = rw.Write(body.Bytes())
}

// api serves a request with one of our tokens; false = refuse it.
func (w *Web) api(rw http.ResponseWriter, r *http.Request, path, token string, kind byte) bool {
	if kind == kindBootstrap {
		return path == "api/v1/session" && r.Method == http.MethodPost && w.create(rw, r, token)
	}
	w.mu.Lock()
	s := w.sessions[token]
	w.mu.Unlock()
	if s == nil {
		return false
	}
	if !s.a.valid() {
		s.close()
		return false
	}
	s.touch()
	s.a.seen.Store(time.Now().Unix())
	switch {
	case path == "api/v1/session" && r.Method == http.MethodDelete:
		s.close()
		rw.WriteHeader(http.StatusNoContent)
		return true
	case path == "api/v1/up" && r.Method == http.MethodPost:
		seq, err := strconv.ParseUint(r.Header.Get("X-Up-Seq"), 10, 53)
		if err != nil {
			return false
		}
		if !s.up.TryLock() { // the one before is still being read
			busy(rw)
			return true
		}
		defer s.up.Unlock()
		body, ok := readBody(rw, r, maxBody)
		if !ok {
			return false
		}
		switch s.uplink(seq, body) {
		case upBusy:
			busy(rw)
		case upBad:
			s.close()
			return false
		default:
			rw.Header().Set("X-Up-Ack", strconv.FormatUint(seq, 10))
			rw.WriteHeader(http.StatusNoContent)
		}
		return true
	case path == "api/v1/down" && r.Method == http.MethodPost:
		cursor, err := strconv.ParseUint(r.Header.Get("X-Down-Cursor"), 10, 53)
		if err != nil {
			return false
		}
		batch, next, ok := s.downlink(r.Context(), cursor)
		if !ok {
			return false
		}
		rw.Header().Set("X-Down-Cursor", strconv.FormatUint(next, 10))
		if len(batch) == 0 {
			rw.WriteHeader(http.StatusNoContent)
			return true
		}
		binaryBody(rw, batch)
		return true
	}
	return false
}

func busy(rw http.ResponseWriter) {
	rw.Header().Set("Retry-After", "1")
	rw.WriteHeader(http.StatusServiceUnavailable)
}

func binaryBody(rw http.ResponseWriter, b []byte) {
	rw.Header().Set("Content-Type", "application/octet-stream")
	rw.Header().Set("X-Content-Type-Options", "nosniff")
	rw.Header().Set("Content-Length", strconv.Itoa(len(b)))
	rc := http.NewResponseController(rw)
	_ = rc.SetWriteDeadline(time.Now().Add(2 * bodyTimeout))
	_, _ = rw.Write(b)
	_ = rc.SetWriteDeadline(time.Time{})
}

func readBody(rw http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	if r.Header.Get("Content-Type") != "application/octet-stream" || r.ContentLength > limit {
		return nil, false
	}
	rc := http.NewResponseController(rw)
	_ = rc.SetReadDeadline(time.Now().Add(bodyTimeout))
	b, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, limit))
	_ = rc.SetReadDeadline(time.Time{})
	return b, err == nil
}

// create exchanges the page's one-time token for a session. A repetition (the
// answer got lost) gets the same session.
func (w *Web) create(rw http.ResponseWriter, r *http.Request, token string) bool {
	body, ok := readBody(rw, r, 64)
	if !ok {
		return false
	}
	f, err := parseFrames(body)
	if err != nil || len(f) != 1 || f[0].typ != fHello {
		return false
	}
	w.mu.Lock()
	b := w.boots[token]
	if b == nil || time.Now().After(b.expires) || !b.a.valid() {
		w.mu.Unlock()
		return false
	}
	var end *session
	if b.s == nil {
		n := 0
		for _, s := range w.sessions {
			if s.a == b.a {
				n++
				if end == nil || s.touched.Load() < end.touched.Load() {
					end = s
				}
			}
		}
		if n < maxAccessSessions {
			end = nil
			if len(w.sessions) >= maxSessions {
				w.mu.Unlock()
				busy(rw)
				return true
			}
		}
		b.s = newSession(w, b.a, w.newToken(kindSession))
		w.sessions[b.s.token] = b.s
	}
	s := b.s
	alive := w.sessions[s.token] == s
	w.mu.Unlock()
	if end != nil {
		end.close()
	}
	if !alive {
		return false
	}
	s.a.seen.Store(time.Now().Unix())
	h := rw.Header()
	h.Set("X-Session-Token", s.token)
	h.Set("X-Down-Cursor", "0")
	h.Set("X-Carrier-Mode", "https")
	binaryBody(rw, appendFrame(nil, fWelcome, 0, nil))
	return true
}

// AccessStatus is one access in the admin UI.
type AccessStatus struct {
	Name     string `json:"name"`
	Sessions int    `json:"sessions"`
	Seen     int64  `json:"seen,omitempty"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
}

// Status reports use per access.
func (w *Web) Status() (list []AccessStatus, refused int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, a := range w.access {
		st := AccessStatus{Name: a.name, Seen: a.seen.Load(), Up: a.up.Load(), Down: a.down.Load()}
		for _, s := range w.sessions {
			if s.a == a {
				st.Sessions++
			}
		}
		list = append(list, st)
	}
	return list, w.refused.Load()
}
