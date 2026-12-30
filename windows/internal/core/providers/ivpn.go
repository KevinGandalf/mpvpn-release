package providers

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/wgquick"
)

// IVPN: the account ID opens a session that registers one WireGuard key
// for the account (POST /v5/session/new with wg_public_key – what the IVPN
// daemon does at login) and returns its tunnel address. Servers from the
// public list, sorted by load. Own implementation of the exchange, no code
// from the IVPN apps.
//
// Post-quantum: an ML-KEM-1024 public key goes along with the WireGuard key.
// The server answers with a ciphertext; SHA-256 of the decapsulated secret
// is the pre-shared key of that WireGuard key, on every IVPN server. The
// key is replaced over POST /v5/session/wg/set with the session token.

// IVPN endpoints (replaced in tests).
var (
	IVPNServers = "https://api.ivpn.net/v5/servers.json"
	IVPNSession = "https://api.ivpn.net/v5/session/new"
	IVPNKeySet  = "https://api.ivpn.net/v5/session/wg/set"
)

type ivpn struct{ list cache }

func init() { register(&ivpn{}) }

func (*ivpn) ID() string                  { return "ivpn" }
func (*ivpn) Name() string                { return "IVPN" }
func (*ivpn) Fields() []Field             { return []Field{{Key: "account", Secret: true}} }
func (*ivpn) RefreshEvery() time.Duration { return 7 * 24 * time.Hour }
func (*ivpn) Protocols() []string         { return []string{ProtoWireGuard} }
func (*ivpn) SharedKey() bool             { return true }

type ivpnGW struct {
	Gateway     string `json:"gateway"`
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	City        string `json:"city"`
	Hosts       []struct {
		Hostname string  `json:"hostname"`
		Host     string  `json:"host"`
		PubKey   string  `json:"public_key"`
		Load     float64 `json:"load"`
	} `json:"hosts"`
}

func (v *ivpn) gateways(ctx context.Context) ([]ivpnGW, error) {
	d, err := v.list.get(30*time.Minute, func() (any, error) {
		req, _ := http.NewRequest(http.MethodGet, IVPNServers, nil)
		var r struct {
			WireGuard []ivpnGW `json:"wireguard"`
		}
		err := getJSON(ctx, httpClient(nil), req, &r)
		return r.WireGuard, err
	})
	if err != nil {
		return nil, err
	}
	return d.([]ivpnGW), nil
}

// ivpnCityID: "Buenos Aires" → "buenos-aires"
func ivpnCityID(c string) string {
	return strings.Trim(nameJunk.ReplaceAllString(strings.ToLower(c), "-"), "-")
}

func (v *ivpn) Locations(ctx context.Context) ([]Location, error) {
	gs, err := v.gateways(ctx)
	if err != nil {
		return nil, err
	}
	by := map[string]*Location{}
	cities := map[string]int{}
	for _, g := range gs {
		if len(g.Hosts) == 0 {
			continue
		}
		c := strings.ToUpper(g.CountryCode)
		if by[c] == nil {
			by[c] = &Location{Code: c, Name: g.Country}
		}
		k := c + "|" + ivpnCityID(g.City)
		if i, ok := cities[k]; ok {
			by[c].Cities[i].Servers += len(g.Hosts)
			continue
		}
		cities[k] = len(by[c].Cities)
		by[c].Cities = append(by[c].Cities, City{ID: ivpnCityID(g.City), Name: g.City, Servers: len(g.Hosts)})
	}
	var out []Location
	for _, l := range by {
		sort.Slice(l.Cities, func(i, j int) bool { return l.Cities[i].Name < l.Cities[j].Name })
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (v *ivpn) Servers(ctx context.Context, country, city, _ string, limit int) ([]Server, error) {
	gs, err := v.gateways(ctx)
	if err != nil {
		return nil, err
	}
	var out []Server
	for _, g := range gs {
		if !strings.EqualFold(g.CountryCode, country) || (city != "" && ivpnCityID(g.City) != city) {
			continue
		}
		for _, h := range g.Hosts {
			out = append(out, Server{ID: h.Hostname, Name: h.Hostname, Host: h.Hostname, IP: h.Host, Country: strings.ToUpper(g.CountryCode),
				City: g.City, CityID: ivpnCityID(g.City), Load: int(h.Load + 0.5), Proto: ProtoWireGuard, PubKey: h.PubKey})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("IVPN has no WireGuard servers in %s %s", country, city)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Load < out[j].Load })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

var ivpnAccount = regexp.MustCompile(`^(i-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}|ivpn[A-Za-z0-9]{8})$`)

// ivpnKEM is the only KEM offered: it is in the Go standard library. The
// IVPN apps add a second one (Classic McEliece or HQC).
const ivpnKEM = "ML-KEM-1024"

type ivpnKEMKey struct {
	Alg string `json:"alg"`
	Key string `json:"key"`
}

type ivpnKEMKeys struct {
	PublicKeys []ivpnKEMKey `json:"public_keys"`
}

type ivpnCiphers struct {
	Ciphers []struct {
		Alg    string `json:"alg"`
		Cipher string `json:"cipher"`
	} `json:"ciphers"`
}

// ivpnKey is a registered WireGuard key.
type ivpnKey struct {
	priv, addr, psk, session string
}

func (k ivpnKey) store(a Account) {
	a["_wgkey"], a["_addr"], a["_psk"], a["_session"] = k.priv, k.addr, k.psk, k.session
}

func ivpnKEMKeyPair() (*mlkem.DecapsulationKey1024, *ivpnKEMKeys, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, err
	}
	pub := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
	return dk, &ivpnKEMKeys{PublicKeys: []ivpnKEMKey{{Alg: ivpnKEM, Key: pub}}}, nil
}

// ivpnPSK derives the pre-shared key. "" without an error: the server sent
// no ciphertext, so it set no PSK for the key either. After an error the
// server has a PSK this side does not know: the key is unusable.
func ivpnPSK(dk *mlkem.DecapsulationKey1024, c ivpnCiphers) (string, error) {
	if len(c.Ciphers) == 0 {
		return "", nil
	}
	if len(c.Ciphers) != 1 || c.Ciphers[0].Alg != ivpnKEM {
		return "", errors.New("IVPN: unexpected post-quantum answer")
	}
	ct, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.Ciphers[0].Cipher))
	if err != nil {
		return "", fmt.Errorf("IVPN: post-quantum answer: %w", err)
	}
	secret, err := dk.Decapsulate(ct)
	if err != nil {
		return "", fmt.Errorf("IVPN: post-quantum answer: %w", err)
	}
	sum := sha256.Sum256(secret)
	clear(secret)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

// post sends v and decodes the JSON answer (errors come with a JSON body
// and a status of their own, whatever the HTTP status is).
func (*ivpn) post(ctx context.Context, url string, v, out any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := httpClient(nil).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("IVPN: HTTP %d", resp.StatusCode)
	}
	return nil
}

const (
	ivpnOK              = 200
	ivpnBadRequest      = 400
	ivpnSessionNotFound = 601
	ivpnCaptcha         = 70001
	ivpnCaptchaWrong    = 70002
	ivpnOTP             = 70011
	ivpnOTPWrong        = 70012
)

func ivpnAddr(ip string) string { return strings.Split(ip, "/")[0] }

// register opens a session with a new key.
func (v *ivpn) register(ctx context.Context, a Account) (ivpnKey, error) {
	dk, kem, err := ivpnKEMKeyPair()
	if err != nil {
		return ivpnKey{}, err
	}
	k, status, ciphers, err := v.newSession(ctx, a, kem)
	if err != nil && status == ivpnBadRequest {
		// no session was opened; the server may not take the KEM key
		slog.Warn("provider: IVPN refused the post-quantum key exchange – logging in without it", "error", err)
		k, _, ciphers, err = v.newSession(ctx, a, nil)
	}
	if err != nil {
		return ivpnKey{}, err
	}
	if k.psk, err = ivpnPSK(dk, ciphers); err != nil {
		// the session is open: replace its key instead of taking a second device
		slog.Warn("provider: IVPN post-quantum key exchange failed – registering a key without it", "error", err)
		return v.setKey(ctx, k.session, "", nil)
	}
	if k.psk == "" {
		slog.Warn("provider: IVPN offered no post-quantum key exchange – classic WireGuard")
	}
	return k, nil
}

func (v *ivpn) newSession(ctx context.Context, a Account, kem *ivpnKEMKeys) (ivpnKey, int, ivpnCiphers, error) {
	fail := func(status int, err error) (ivpnKey, int, ivpnCiphers, error) {
		return ivpnKey{}, status, ivpnCiphers{}, err
	}
	priv, err := NewKey()
	if err != nil {
		return fail(0, err)
	}
	pub, err := PublicKey(priv)
	if err != nil {
		return fail(0, err)
	}
	var r struct {
		Status    int    `json:"status"`
		Message   string `json:"message"`
		Token     string `json:"token"`
		CaptchaID string `json:"captcha_id"`
		Captcha   string `json:"captcha_image"`
		WireGuard struct {
			Status    int         `json:"status"`
			Message   string      `json:"message"`
			IPAddress string      `json:"ip_address"`
			KEM       ivpnCiphers `json:"kem"`
		} `json:"wireguard"`
	}
	err = v.post(ctx, IVPNSession, struct {
		Username  string       `json:"username"`
		Force     bool         `json:"force"`
		PublicKey string       `json:"wg_public_key"`
		KEM       *ivpnKEMKeys `json:"kem,omitempty"`
		OTP       string       `json:"confirmation,omitempty"`
		CaptchaID string       `json:"captcha_id,omitempty"`
		Captcha   string       `json:"captcha,omitempty"`
	}{strings.TrimSpace(a["account"]), false, pub, kem, strings.ReplaceAll(a[AnswerOTP], " ", ""), a[AnswerCaptchaID], strings.TrimSpace(a[AnswerCaptcha])}, &r)
	if err != nil {
		return fail(0, err)
	}
	switch r.Status {
	case ivpnOK:
	case 401:
		return fail(r.Status, ErrAuth)
	case 602:
		return fail(r.Status, errors.New("IVPN: too many devices are logged in – log one out in the IVPN account (Devices) and try again"))
	case ivpnCaptcha, ivpnCaptchaWrong:
		if r.CaptchaID == "" || !captchaImage.MatchString(r.Captcha) {
			return fail(r.Status, errors.New("IVPN asks for a captcha but sent no picture – try again later"))
		}
		return fail(r.Status, &Challenge{Kind: "captcha", Invalid: r.Status == ivpnCaptchaWrong, ID: r.CaptchaID, Image: r.Captcha, name: "IVPN"})
	case ivpnOTP, ivpnOTPWrong:
		return fail(r.Status, &Challenge{Kind: "2fa", Invalid: r.Status == ivpnOTPWrong, name: "IVPN"})
	default:
		if r.Message == "" {
			r.Message = fmt.Sprintf("status %d", r.Status)
		}
		return fail(r.Status, fmt.Errorf("IVPN: %s", r.Message))
	}
	addr := ivpnAddr(r.WireGuard.IPAddress)
	if addr == "" {
		if r.WireGuard.Message != "" {
			return fail(r.Status, fmt.Errorf("IVPN WireGuard: %s", r.WireGuard.Message))
		}
		return fail(r.Status, errors.New("IVPN: no WireGuard address in the answer"))
	}
	return ivpnKey{priv: priv, addr: addr, session: r.Token}, r.Status, r.WireGuard.KEM, nil
}

// setKey replaces the WireGuard key of a session. current is the public key
// in use: the server keeps it while the uplinks move; without it the server
// drops all keys of the session.
func (v *ivpn) setKey(ctx context.Context, session, current string, kem *ivpnKEMKeys) (ivpnKey, error) {
	k, _, err := v.setKeyCiphers(ctx, session, current, kem)
	return k, err
}

func (v *ivpn) setKeyCiphers(ctx context.Context, session, current string, kem *ivpnKEMKeys) (ivpnKey, ivpnCiphers, error) {
	fail := func(err error) (ivpnKey, ivpnCiphers, error) { return ivpnKey{}, ivpnCiphers{}, err }
	priv, err := NewKey()
	if err != nil {
		return fail(err)
	}
	pub, err := PublicKey(priv)
	if err != nil {
		return fail(err)
	}
	var r struct {
		Status    int         `json:"status"`
		Message   string      `json:"message"`
		IPAddress string      `json:"ip_address"`
		KEM       ivpnCiphers `json:"kem"`
	}
	err = v.post(ctx, IVPNKeySet, struct {
		Session   string       `json:"session_token"`
		PublicKey string       `json:"public_key"`
		Connected string       `json:"connected_public_key"`
		KEM       *ivpnKEMKeys `json:"kem,omitempty"`
	}{session, pub, current, kem}, &r)
	if err != nil {
		return fail(err)
	}
	switch r.Status {
	case ivpnOK:
	case ivpnSessionNotFound:
		return fail(ErrSession)
	default:
		if r.Message == "" {
			r.Message = fmt.Sprintf("status %d", r.Status)
		}
		return fail(fmt.Errorf("IVPN: %s", r.Message))
	}
	addr := ivpnAddr(r.IPAddress)
	if addr == "" {
		return fail(errors.New("IVPN: no WireGuard address in the answer"))
	}
	return ivpnKey{priv: priv, addr: addr, session: session}, r.KEM, nil
}

// Rotate registers a new WireGuard key (with a new post-quantum PSK) for the
// session in a and returns the changed account.
func (v *ivpn) Rotate(ctx context.Context, a Account) (Account, error) {
	if a["_session"] == "" {
		return nil, ErrSession
	}
	current, err := PublicKey(a["_wgkey"])
	if err != nil {
		return nil, err
	}
	dk, kem, err := ivpnKEMKeyPair()
	if err != nil {
		return nil, err
	}
	k, ciphers, err := v.setKeyCiphers(ctx, a["_session"], current, kem)
	if err != nil {
		return nil, err
	}
	if k.psk, err = ivpnPSK(dk, ciphers); err != nil {
		// the server expects a PSK we do not have; the key in use stays
		return nil, err
	}
	if k.psk == "" && a["_psk"] != "" {
		return nil, errors.New("IVPN: the server offered no post-quantum key exchange this time – keeping the current key")
	}
	out := Account{}
	for f, x := range a {
		out[f] = x
	}
	k.store(out)
	return out, nil
}

func (v *ivpn) CheckAccount(ctx context.Context, a Account) (Account, error) {
	acct := strings.TrimSpace(a["account"])
	if !ivpnAccount.MatchString(acct) {
		return nil, errors.New("IVPN: the account ID looks like i-XXXX-XXXX-XXXX")
	}
	out := Account{"account": acct}
	// Without a session token the login is from before the post-quantum
	// exchange (or the session is gone): log in again.
	if a["_wgkey"] != "" && a["_addr"] != "" && a["_session"] != "" {
		ivpnKey{priv: a["_wgkey"], addr: a["_addr"], psk: a["_psk"], session: a["_session"]}.store(out)
		return out, nil
	}
	k, err := v.register(ctx, a)
	if err != nil {
		return nil, err
	}
	k.store(out)
	return out, nil
}

func (v *ivpn) Config(ctx context.Context, a Account, s Server, _ string) (string, error) {
	if a["_wgkey"] == "" || a["_addr"] == "" {
		return "", errors.New("IVPN: no WireGuard key registered – store the login again")
	}
	// the list is cached; it also tells whether the server still exists
	if s.PubKey == "" || s.IP == "" {
		ss, err := v.Servers(ctx, s.Country, s.CityID, ProtoWireGuard, 0)
		if err != nil {
			return "", err
		}
		for _, x := range ss {
			if x.Host == s.Host {
				s = x
			}
		}
		if s.PubKey == "" {
			return "", fmt.Errorf("IVPN: server %s is not offered any more", s.Host)
		}
	}
	conf := wgConf(a["_wgkey"], a["_addr"]+"/32", []string{"172.16.0.1"}, s.PubKey, s.IP+":2049")
	if a["_psk"] != "" {
		conf += wgquick.PQMark + ivpnKEM + "\nPresharedKey = " + a["_psk"] + "\n"
	}
	return conf, nil
}
