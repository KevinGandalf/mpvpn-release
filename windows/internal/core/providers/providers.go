// Package providers is the provider assistant: it talks to the APIs of VPN
// providers (log in, list countries, cities and servers, register a
// WireGuard key) and builds ordinary WireGuard uplinks from them – no
// scripts, everything in Go. Uplinks of providers whose keys expire (PIA)
// are renewed in the background (manager.go). docs/anbieter-assistent.md.
package providers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
)

// Location is a country with its cities (regions).
type Location struct {
	Code   string `json:"code"`
	Name   string `json:"name"`
	Cities []City `json:"cities"`
}

// City is a place servers can be chosen from.
type City struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Servers int    `json:"servers,omitempty"`
}

// Server is one VPN server.
type Server struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Host    string `json:"host"`
	IP      string `json:"ip"`
	Country string `json:"country"`
	City    string `json:"city"`
	CityID  string `json:"city_id,omitempty"`
	Load    int    `json:"load,omitempty"` // percent, -1 = unknown
	Proto   string `json:"proto,omitempty"`
	PubKey  string `json:"-"`
	// Entry: Mullvad multihop – the relay (hostname, or place "cc-city")
	// the tunnel enters at; Host is the exit.
	Entry string `json:"entry,omitempty"`
}

// Protocols of a uplink a provider can build.
const (
	ProtoWireGuard  = "wireguard"
	ProtoOpenVPNUDP = "openvpn_udp"
	ProtoOpenVPNTCP = "openvpn_tcp"
	ProtoIPsec      = "ipsec" // IKEv2
)

// Account holds the credentials of one provider (from the encrypted store).
type Account map[string]string

// Field is a credential the UI asks for.
type Field struct {
	Key      string `json:"key"`
	Secret   bool   `json:"secret"`
	Optional bool   `json:"optional,omitempty"`
	// Multiline: a pasted file (a CA certificate), shown as a text area.
	Multiline bool `json:"multiline,omitempty"`
	// Protos: the protocols that need this field (empty = all). Where a
	// provider sets it, the UI shows one section per protocol with its fields.
	Protos []string `json:"protos,omitempty"`
}

// internalKeys are account values the assistant keeps besides the
// credentials: the account-wide WireGuard key and its address for providers
// that register one key per account (Mullvad, IVPN, AzireVPN), plus the
// post-quantum pre-shared key and the session token (IVPN).
var internalKeys = []string{"_wgkey", "_addr", "_dns", "_psk", "_session"}

// Provider is one VPN provider with an API.
type Provider interface {
	ID() string
	Name() string
	Fields() []Field
	// CheckAccount verifies the credentials against the provider and
	// returns what to store (the credentials, plus a registered account-wide
	// WireGuard key where the provider works that way).
	CheckAccount(ctx context.Context, a Account) (Account, error)
	// Protocols the provider's uplinks can use (first = default).
	Protocols() []string
	Locations(ctx context.Context) ([]Location, error)
	// Servers lists servers of a country, optionally a city, best first.
	Servers(ctx context.Context, country, city, proto string, limit int) ([]Server, error)
	// Config builds a wg-quick profile for s. priv is the uplink's own
	// private key ("" = new uplink); providers that hand out the key ignore it.
	Config(ctx context.Context, a Account, s Server, priv string) (string, error)
	// RefreshEvery is the default renewal period (0 = keys do not expire).
	RefreshEvery() time.Duration
}

// rotator is a provider that can replace its account-wide WireGuard key.
// Rotate returns the changed account; the key in use stays valid until the
// uplinks have moved.
type rotator interface {
	Rotate(ctx context.Context, a Account) (Account, error)
}

// ErrSession: the provider no longer knows the login (device removed), or it
// is from an MPVPN version that did not keep the session.
var ErrSession = errors.New("the login has to be renewed: store the account again (the provider counts a new device; remove the old one in your account)")

// Answers to a Challenge, given to CheckAccount beside the credentials and
// never stored.
const (
	AnswerOTP       = "otp"
	AnswerCaptcha   = "captcha"
	AnswerCaptchaID = "captcha_id"
)

// Challenge: the provider wants one more thing from the person before it
// lets them in. The login is tried again with the answer.
type Challenge struct {
	Kind    string `json:"kind"`            // "2fa" or "captcha"
	Invalid bool   `json:"invalid"`         // the last answer was wrong
	ID      string `json:"id,omitempty"`    // captcha: sent back as captcha_id
	Image   string `json:"image,omitempty"` // captcha: data URL
	name    string // provider
}

func (c *Challenge) Error() string {
	switch {
	case c.Kind == "2fa" && c.Invalid:
		return c.name + ": the two-factor code is not valid (any more) – enter the current one"
	case c.Kind == "2fa":
		return c.name + ": the account uses two-factor authentication – enter the current code (otp)"
	case c.Invalid:
		return c.name + ": wrong captcha – try again"
	}
	return c.name + " asks for a captcha – solve it in the admin UI (menu Anbieter)"
}

// captchaImage lets only a plain inline picture through to the admin UI.
var captchaImage = regexp.MustCompile(`^data:image/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$`)

// All providers with an API, by ID.
var All = map[string]Provider{}

func register(p Provider) { All[p.ID()] = p }

// List returns the providers in display order.
func List() []Provider {
	out := make([]Provider, 0, len(All))
	for _, p := range All {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// Dial is used for every provider request. main.go sets it: through the
// tunnels when one is up, else past them over the WAN (the first uplink of
// a new box has no tunnel yet).
var Dial func(ctx context.Context, network, addr string) (net.Conn, error) = (&net.Dialer{Timeout: 10 * time.Second}).DialContext

func httpClient(tlsCfg func(*http.Transport)) *http.Client {
	tr := &http.Transport{DialContext: func(ctx context.Context, n, a string) (net.Conn, error) { return Dial(ctx, n, a) },
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second}
	if tlsCfg != nil {
		tlsCfg(tr)
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

const userAgent = "MPVPN provider assistant"

// getJSON fetches url into v.
func getJSON(ctx context.Context, c *http.Client, req *http.Request, v any) error {
	req = req.WithContext(ctx)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ErrAuth
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s: HTTP %d", req.URL.Host, resp.StatusCode)
	}
	return json.Unmarshal(b, v)
}

// ErrAuth: the provider rejected the credentials.
var ErrAuth = errors.New("the provider rejected the login – check the credentials")

// cache keeps the location lists for a while (they change rarely).
type cache struct {
	mu   sync.Mutex
	at   time.Time
	data any
}

func (c *cache) get(ttl time.Duration, load func() (any, error)) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.data != nil && time.Since(c.at) < ttl {
		return c.data, nil
	}
	d, err := load()
	if err != nil {
		if c.data != nil {
			return c.data, nil // stale beats nothing
		}
		return nil, err
	}
	c.data, c.at = d, time.Now()
	return d, nil
}

// NewKey returns a WireGuard private key (base64).
func NewKey() (string, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", err
	}
	k[0] &= 248
	k[31] = k[31]&127 | 64
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

// PublicKey derives the public key of a base64 private key.
func PublicKey(priv string) (string, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(priv))
	if err != nil || len(k) != 32 {
		return "", errors.New("invalid WireGuard private key")
	}
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(p), nil
}

// PrivateKeyOf returns the PrivateKey line of a wg-quick profile.
func PrivateKeyOf(conf string) string {
	for _, l := range strings.Split(conf, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "PrivateKey") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// fetchText downloads a small text file (an OpenVPN profile).
func fetchText(ctx context.Context, u string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("User-Agent", userAgent)
	resp, err := httpClient(nil).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(b), err
}

// withCredentials puts user name and password into an OpenVPN profile
// (inline <auth-user-pass>, replacing a file reference).
func withCredentials(profile, user, pass string) string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(profile, "\r\n", "\n"), "\n") {
		if f := strings.Fields(l); len(f) > 0 && strings.EqualFold(f[0], "auth-user-pass") {
			out = append(out, "auth-user-pass")
			continue
		}
		out = append(out, l)
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n<auth-user-pass>\n" + user + "\n" + pass + "\n</auth-user-pass>\n"
}

// wgConf writes a wg-quick profile.
func wgConf(priv, addr string, dns []string, pub, endpoint string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s\n", priv, addr)
	if len(dns) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dns, ", "))
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n", pub, endpoint)
	return b.String()
}

// UnavailableReason is non-empty for a provider whose API is switched off
// (Mullvad: mullvad_api=no); the assistant shows it instead of the form.
func UnavailableReason(id string) string {
	if u, ok := All[id].(interface{ Unavailable() string }); ok {
		return u.Unavailable()
	}
	return ""
}
