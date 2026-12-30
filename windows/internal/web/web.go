// Package web is the web interface. It listens on this PC only; a page is
// served to browsers that were opened by the program itself.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/app"
	"github.com/KevinGandalf/mpvpn-win/internal/check"
	"github.com/KevinGandalf/mpvpn-win/internal/core/openvpn"
	"github.com/KevinGandalf/mpvpn-win/internal/core/providers"
	"github.com/KevinGandalf/mpvpn-win/internal/core/uplink"
	"github.com/KevinGandalf/mpvpn-win/internal/engine"
	"github.com/KevinGandalf/mpvpn-win/internal/split"
	"github.com/KevinGandalf/mpvpn-win/internal/tray"
	"github.com/KevinGandalf/mpvpn-win/internal/updater"
	"github.com/KevinGandalf/mpvpn-win/internal/winsys"
)

// Port is the usual port of the web interface.
const Port = 7878

const (
	cookie    = "mpvpnlite"
	ticketTTL = 2 * time.Minute
	probes    = 4
)

//go:embed index.html
var page string

var logo = "data:image/png;base64," + base64.StdEncoding.EncodeToString(tray.LogoPNG)

// Listen opens the port on the loopback address: the usual one, or a free one
// when it is taken (other program, or reserved by Hyper-V).
func Listen() (net.Listener, error) {
	l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", Port))
	if err != nil {
		l, err = net.Listen("tcp4", "127.0.0.1:0")
	}
	return l, err
}

// Server serves the page and its API.
type Server struct {
	App     *app.App
	Exe     string        // for the firewall check
	Logs    func() string // last lines of the log
	Quit    func()
	Secret  string // the program's own key: a second start asks with it for a ticket
	Version string
	// Autostart reads and changes whether the program starts with Windows.
	Autostart Autostart
	Updates   *updater.Updater

	addr    netip.AddrPort
	session string

	mu        sync.Mutex
	tickets   map[string]time.Time
	autostart bool // asking Windows takes too long to do it for every status
}

// Autostart is the scheduled task.
type Autostart interface {
	Enabled() bool
	Set(on bool) error
}

func (s *Server) readAutostart() {
	on := s.Autostart.Enabled()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.autostart = on
}

func (s *Server) setAutostart(on bool) error {
	err := s.Autostart.Set(on)
	s.readAutostart()
	return err
}

// Token returns a random key.
func Token() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Serve runs until the listener is closed.
func (s *Server) Serve(l net.Listener) error {
	s.addr = l.Addr().(*net.TCPAddr).AddrPort()
	s.session = Token()
	s.tickets = map[string]time.Time{}
	go s.readAutostart()
	srv := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(l)
}

// Ticket returns an address that logs one browser in, once.
func (s *Server) Ticket() string {
	t := Token()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, at := range s.tickets {
		if time.Since(at) > ticketTTL {
			delete(s.tickets, k)
		}
	}
	s.tickets[t] = time.Now()
	return fmt.Sprintf("http://%s/open/%s", s.addr, t)
}

func (s *Server) redeem(t string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.tickets[t]
	delete(s.tickets, t)
	return ok && time.Since(at) < ticketTTL
}

func same(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) loggedIn(r *http.Request) bool {
	c, err := r.Cookie(cookie)
	return err == nil && same(c.Value, s.session)
}

func (s *Server) handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", s.index)
	// The ticket is in the path: explorer.exe, which opens the browser, trips
	// over "?" and "=" in addresses.
	m.HandleFunc("GET /open/{ticket}", s.open)
	m.HandleFunc("POST /own/ticket", s.own(func(w http.ResponseWriter) { fmt.Fprint(w, s.Ticket()) }))
	m.HandleFunc("POST /own/quit", s.own(func(w http.ResponseWriter) { go s.Quit() }))

	m.HandleFunc("GET /api/status", s.api(func(r *http.Request) (any, error) {
		return s.status(), nil
	}))
	m.HandleFunc("GET /api/log", s.api(func(*http.Request) (any, error) { return map[string]string{"log": s.Logs()}, nil }))
	m.HandleFunc("GET /api/check", s.api(s.check))
	m.HandleFunc("GET /api/exits", s.api(s.exits))
	m.HandleFunc("POST /api/connect", s.do(func(request) error { return s.App.Connect() }))
	m.HandleFunc("POST /api/disconnect", s.do(func(request) error { return s.App.Disconnect() }))
	m.HandleFunc("POST /api/tunnel/add", s.do(func(q request) error {
		x := app.Extra{User: q.User, Password: q.Password}
		for _, f := range q.Files {
			x.Files = append(x.Files, openvpn.File{Name: f.Name, Data: []byte(f.Text)})
		}
		return s.App.AddWith(q.Name, q.Conf, x)
	}))
	m.HandleFunc("POST /api/tunnel/remove", s.do(func(q request) error { return s.App.Remove(q.Name) }))
	m.HandleFunc("POST /api/tunnel/enable", s.do(func(q request) error { return s.App.Enable(q.Name, q.On) }))
	m.HandleFunc("POST /api/tunnel/first", s.do(func(q request) error { return s.App.First(q.Name) }))
	m.HandleFunc("POST /api/strategy", s.do(func(q request) error { return s.App.SetStrategy(q.Name) }))
	m.HandleFunc("POST /api/guard", s.do(func(q request) error { return s.App.SetGuard(q.On) }))
	m.HandleFunc("POST /api/kill", s.do(func(q request) error { return s.App.SetKillSwitch(q.On) }))
	m.HandleFunc("POST /api/lock", s.do(func(request) error { return s.App.Lock() }))
	m.HandleFunc("POST /api/autostart", s.do(func(q request) error { return s.setAutostart(q.On) }))
	m.HandleFunc("POST /api/check_updates", s.do(func(q request) error { return s.App.SetCheckUpdates(q.On) }))
	m.HandleFunc("POST /api/update/check", s.do(func(request) error { return s.Updates.Check(context.Background()) }))
	m.HandleFunc("POST /api/update/apply", s.do(func(request) error {
		go s.Updates.Apply(context.Background()) // the page follows the state
		return nil
	}))
	m.HandleFunc("GET /api/split", s.api(func(*http.Request) (any, error) { return s.App.Split(), nil }))
	m.HandleFunc("GET /api/programs", s.api(func(*http.Request) (any, error) { return winsys.Programs(), nil }))
	m.HandleFunc("POST /api/split/set", s.api(func(r *http.Request) (any, error) {
		var rs []split.Rule
		if err := json.NewDecoder(r.Body).Decode(&rs); err != nil {
			return nil, errors.New("Ungültige Anfrage")
		}
		if err := s.App.SetSplit(rs); err != nil {
			return nil, err
		}
		return s.App.Split(), nil
	}))
	m.HandleFunc("GET /api/providers", s.api(func(*http.Request) (any, error) { return s.App.Providers(), nil }))
	m.HandleFunc("POST /api/providers/login", s.provider(func(ctx context.Context, q providerRequest) (any, error) {
		c, err := s.App.ProviderLogin(ctx, q.ID, q.Values)
		return map[string]any{"challenge": c, "providers": s.App.Providers()}, err
	}))
	m.HandleFunc("POST /api/providers/logout", s.provider(func(_ context.Context, q providerRequest) (any, error) {
		s.App.ProviderLogout(q.ID)
		return s.App.Providers(), nil
	}))
	m.HandleFunc("POST /api/providers/locations", s.provider(func(ctx context.Context, q providerRequest) (any, error) {
		return s.App.ProviderLocations(ctx, q.ID)
	}))
	m.HandleFunc("POST /api/providers/servers", s.provider(func(ctx context.Context, q providerRequest) (any, error) {
		return s.App.ProviderServers(ctx, q.ID, q.CreateRequest)
	}))
	m.HandleFunc("POST /api/providers/add", s.provider(func(ctx context.Context, q providerRequest) (any, error) {
		return s.App.ProviderAdd(ctx, q.ID, q.CreateRequest)
	}))
	m.HandleFunc("GET /api/blocker", s.api(func(*http.Request) (any, error) { return s.App.Blocker(), nil }))
	m.HandleFunc("POST /api/blocker/set", s.block(s.App.SetBlocker))
	m.HandleFunc("POST /api/blocker/allow", s.block(func(q app.BlockerEdit) error { return s.App.AllowName(q.Name) }))
	m.HandleFunc("POST /api/blocker/pause", s.block(func(q app.BlockerEdit) error {
		return s.App.PauseBlocker(time.Duration(q.Minutes) * time.Minute)
	}))
	m.HandleFunc("POST /api/blocker/refresh", s.block(func(app.BlockerEdit) error { return s.App.RefreshBlocker() }))
	m.HandleFunc("POST /api/lan", s.do(func(q request) error { return s.App.SetLAN(q.On) }))
	m.HandleFunc("POST /api/firewall", s.do(func(request) error { return check.AllowFirewall(s.Exe) }))
	m.HandleFunc("POST /api/quit", s.do(func(request) error { go s.Quit(); return nil }))
	m.HandleFunc("POST /api/leak/start", s.api(s.leakStart))
	m.HandleFunc("POST /api/leak/result", s.api(s.leakResult))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Another website could point its name at 127.0.0.1 (DNS rebinding).
		if r.Host != s.addr.String() {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		m.ServeHTTP(w, r)
	})
}

func (s *Server) open(w http.ResponseWriter, r *http.Request) {
	if s.redeem(r.PathValue("ticket")) {
		http.SetCookie(w, &http.Cookie{Name: cookie, Value: s.session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if !s.loggedIn(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `<!DOCTYPE html><meta charset="utf-8"><title>MPVPN Lite</title><p style="font:1.1rem sans-serif;margin:3rem">Bitte MPVPN Lite über das Startmenü öffnen. Diese Seite geht nur für den Browser auf, den das Programm selbst geöffnet hat.</p>`)
		return
	}
	nonce := Token()
	// The leak test has to try addresses on the internet (connect-src https:).
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; connect-src 'self' https:; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, strings.NewReplacer("{{nonce}}", nonce, "{{logo}}", logo).Replace(page))
}

// own is for a second start of the program.
func (s *Server) own(f func(w http.ResponseWriter)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !same(r.Header.Get("X-MPVPN-Secret"), s.Secret) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		f(w)
	}
}

type request struct {
	Name string `json:"name"`
	Conf string `json:"conf"`
	On   bool   `json:"on"`
	// OpenVPN only
	User     string `json:"user"`
	Password string `json:"password"`
	Files    []struct {
		Name string `json:"name"`
		Text string `json:"text"`
	} `json:"files"`
}

func (s *Server) api(f func(r *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fail := func(code int, text string) {
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(map[string]string{"error": text})
		}
		if !s.loggedIn(r) {
			fail(http.StatusUnauthorized, "Nicht angemeldet. Bitte MPVPN Lite über das Startmenü öffnen.")
			return
		}
		if o := r.Header.Get("Origin"); r.Method != http.MethodGet &&
			(r.Header.Get("X-MPVPN") != "1" || (o != "" && o != "http://"+s.addr.String())) {
			fail(http.StatusForbidden, "Anfrage kam nicht von dieser Seite")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		v, err := f(r)
		if err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
		json.NewEncoder(w).Encode(v)
	}
}

func (s *Server) do(f func(q request) error) http.HandlerFunc {
	return s.api(func(r *http.Request) (any, error) {
		var q request
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			return nil, errors.New("Ungültige Anfrage")
		}
		if err := f(q); err != nil {
			return nil, err
		}
		return s.status(), nil
	})
}

type providerRequest struct {
	ID     string            `json:"id"`
	Values map[string]string `json:"values"` // the login
	providers.CreateRequest
}

// provider is for requests that ask a VPN provider.
func (s *Server) provider(f func(ctx context.Context, q providerRequest) (any, error)) http.HandlerFunc {
	return s.api(func(r *http.Request) (any, error) {
		var q providerRequest
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			return nil, errors.New("Ungültige Anfrage")
		}
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		return f(ctx, q)
	})
}

// block is do for the ad blocker's own section.
func (s *Server) block(f func(q app.BlockerEdit) error) http.HandlerFunc {
	return s.api(func(r *http.Request) (any, error) {
		var q app.BlockerEdit
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			return nil, errors.New("Ungültige Anfrage")
		}
		if err := f(q); err != nil {
			return nil, err
		}
		return s.App.Blocker(), nil
	})
}

func (s *Server) status() any {
	s.mu.Lock()
	auto := s.autostart
	s.mu.Unlock()
	return struct {
		app.Status
		Version   string        `json:"version"`
		Autostart bool          `json:"autostart"`
		Update    updater.State `json:"update"`
	}{s.App.Status(), s.Version, auto, s.Updates.State()}
}

func lanAddrs() (out []netip.Addr) {
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
			out = append(out, p.Addr())
		}
	}
	return out
}

// bypassTarget answers plain web requests at a fixed address.
const bypassTarget = "1.1.1.1"

func (s *Server) killSwitch(ctx context.Context, st app.Status) check.Result {
	var line, got, known bool
	if st.Connected {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if c, err := uplink.DialPhysical(ctx, "tcp", bypassTarget+":80"); err == nil {
			c.Close()
			line = true
		}
		got, known = check.Bypass(s.App.LocalAddr(), bypassTarget)
	}
	return check.KillSwitch(st.Connected, st.KillSwitch, st.KillOn, st.Locked, line, got, known)
}

func (s *Server) check(r *http.Request) (any, error) {
	ps, rs := check.ReadFirewall()
	out := []check.Result{check.WebPort(s.addr, Port, lanAddrs()), check.Firewall(ps, rs, s.Exe)}
	st := s.App.Status()
	out = append(out, s.killSwitch(r.Context(), st))
	d := check.Result{ID: "dns", Title: "DNS-Schutz"}
	server := uplink.PhysicalDNSServer()
	switch {
	case !st.Connected:
		d.State, d.Text = check.Unknown, "Wird geprüft, sobald MPVPN Lite verbunden ist."
	case server == "":
		d.State, d.Text = check.Unknown, "Das Netzwerk hat keinen DNS-Server, an dem sich das prüfen lässt."
	default:
		host, _, _ := net.SplitHostPort(server)
		bypass := check.DNSBypass(host)
		switch {
		case bypass:
			d.State, d.Text = check.Bad, "Andere Programme können DNS-Anfragen am Tunnel vorbei an "+host+" schicken."
			if !st.GuardOn && st.GuardError == "" {
				d.Text += " Der DNS-Schutz ist ausgeschaltet."
			}
		case st.GuardOn:
			d.State, d.Text = check.OK, "DNS-Anfragen am Tunnel vorbei sind gesperrt. Ein Versuch über "+host+" blieb ohne Antwort."
		default:
			d.State, d.Text = check.Warn, "Der DNS-Schutz ist nicht aktiv, aber ein Versuch über "+host+" blieb ohne Antwort."
		}
	}
	if st.GuardError != "" {
		d.Text += " Windows meldete: " + st.GuardError
	}
	return append(out, d), nil
}

func (s *Server) exits(r *http.Request) (any, error) {
	line, tunnels := s.App.Exits(r.Context())
	return map[string]any{"line": line, "tunnels": tunnels}, nil
}

var (
	stun = []string{"stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478"}
	// addresses, not names: our resolver gives out no IPv6 addresses
	ipv6Targets = []string{"https://[2606:4700:4700::1111]/", "https://[2001:4860:4860::8888]/"}
)

func (s *Server) leakStart(*http.Request) (any, error) {
	d := s.App.DNS()
	if d == nil {
		return nil, errors.New("Bitte zuerst verbinden")
	}
	token := Token()[:20]
	d.ExpectProbe(token)
	names := []string{}
	for i := range probes {
		names = append(names, fmt.Sprintf("%c.%s.%s", 'a'+i, token, engine.ProbeDomain))
	}
	return map[string]any{"token": token, "dns": names, "stun": stun, "ipv6": ipv6Targets}, nil
}

func (s *Server) leakResult(r *http.Request) (any, error) {
	var q struct {
		Token  string   `json:"token"`
		IPv6   bool     `json:"ipv6"`
		WebRTC bool     `json:"webrtc"`
		Addrs  []string `json:"addrs"`
	}
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil || len(q.Addrs) > 64 {
		return nil, errors.New("Ungültige Anfrage")
	}
	d := s.App.DNS()
	if d == nil {
		return nil, errors.New("Bitte zuerst verbinden")
	}
	seen, err := d.TakeProbe(q.Token)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	line, tunnels := s.App.Exits(ctx)
	return map[string]any{
		"line": line, "tunnels": tunnels,
		"results": Judge(seen, q.IPv6, q.WebRTC, q.Addrs, line, tunnels),
	}, nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Judge turns what the browser saw into results.
func Judge(seen int, ipv6, webrtc bool, addrs []string, line app.Exit, tunnels []app.Exit) []check.Result {
	var out []check.Result

	ip := check.Result{ID: "ip", Title: "Öffentliche Adresse"}
	good, bad := 0, []string{}
	for _, t := range tunnels {
		switch {
		case t.IP == "":
		case t.IP == line.IP:
			bad = append(bad, t.Name)
		default:
			good++
		}
	}
	switch {
	case len(bad) > 0:
		ip.State, ip.Text = check.Bad, "Diese Tunnel zeigen deine eigene Adresse: "+strings.Join(bad, ", ")+"."
	case good == 0:
		ip.State, ip.Text = check.Unknown, "Die Adressen der Tunnel ließen sich nicht ermitteln."
	case line.IP == "":
		ip.State, ip.Text = check.Unknown, "Die Adresse deines Anschlusses ließ sich nicht ermitteln. Vergleiche selbst mit der Liste."
	default:
		ip.State, ip.Text = check.OK, "Webseiten sehen die Adresse eines Tunnels, nicht die deines Anschlusses."
	}
	out = append(out, ip)

	v6 := check.Result{ID: "ipv6", Title: "IPv6", State: check.OK, Text: "Über IPv6 war nichts im Internet erreichbar. Die Tunnel nutzen nur IPv4, deshalb sperrt MPVPN Lite IPv6."}
	var public, private []string
	for _, x := range addrs {
		a, err := netip.ParseAddr(x)
		if err != nil {
			continue // "….local": the browser hides the local address
		}
		a = a.Unmap().WithZone("")
		if !a.IsGlobalUnicast() {
			continue
		}
		if a.IsPrivate() || cgnat.Contains(a) || netip.MustParsePrefix("198.18.0.0/15").Contains(a) {
			if !slices.Contains(private, a.String()) {
				private = append(private, a.String())
			}
			continue
		}
		if !slices.Contains(public, a.String()) {
			public = append(public, a.String())
		}
		if a.Is6() {
			ipv6 = true
		}
	}
	if ipv6 {
		v6.State, v6.Text = check.Bad, "Dieser PC geht über IPv6 am Tunnel vorbei ins Internet."
	}
	out = append(out, v6)

	d := check.Result{ID: "dns", Title: "DNS im Browser"}
	switch {
	case seen >= probes:
		d.State, d.Text = check.OK, "Der Browser fragt Namen über MPVPN Lite ab."
	case seen > 0:
		d.State, d.Text = check.Warn, "Nur ein Teil der DNS-Anfragen kam bei MPVPN Lite an."
	default:
		d.State, d.Text = check.Warn, "Der Browser fragt Namen nicht bei MPVPN Lite ab. Meist liegt das am „sicheren DNS“ im Browser. Das läuft auch durch den Tunnel, aber zu einem anderen DNS-Anbieter."
	}
	out = append(out, d)

	w := check.Result{ID: "webrtc", Title: "WebRTC", State: check.OK}
	leaks := []string{}
	for _, p := range public {
		if a := netip.MustParseAddr(p); a.Is6() || p == line.IP {
			leaks = append(leaks, p)
		}
	}
	switch {
	case len(leaks) > 0:
		w.State, w.Text = check.Bad, "Webseiten sehen über WebRTC deine echte Adresse: "+strings.Join(leaks, ", ")+". Schalte in den Einstellungen den Kill-Switch ein und teste noch einmal."
	case !webrtc || len(public) == 0:
		w.Text = "WebRTC verrät keine öffentliche Adresse."
	case line.IP == "":
		w.State, w.Text = check.Unknown, "Über WebRTC sichtbar: "+strings.Join(public, ", ")+". Prüfe selbst, ob das dein Anschluss ist."
	default:
		w.Text = "Webseiten sehen über WebRTC nur die Adresse eines Tunnels: " + strings.Join(public, ", ") + "."
	}
	if len(private) > 0 {
		w.Text += " Außerdem sichtbar ist die lokale Adresse " + strings.Join(private, ", ") + ". Sie verrät deinen Anschluss nicht."
	}
	return append(out, w)
}
