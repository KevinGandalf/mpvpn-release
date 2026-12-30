package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/providers"
	"github.com/KevinGandalf/mpvpn-win/internal/core/store"
	"github.com/KevinGandalf/mpvpn-win/internal/core/uplink"
	"github.com/KevinGandalf/mpvpn-win/internal/core/wgquick"
)

// accountStore keeps what the provider assistant stores in config.json.
type accountStore struct{ a *App }

func (s accountStore) get(k string) (string, error) { return s.a.config().Providers[k], nil }

func (s accountStore) set(k, v string) error {
	s.a.op.Lock()
	defer s.a.op.Unlock()
	return s.a.change(func(c *Config) error { c.setProvider(k, v); return nil })
}

func (c *Config) setProvider(k, v string) {
	if v == "" {
		delete(c.Providers, k)
		return
	}
	if c.Providers == nil {
		c.Providers = map[string]string{}
	}
	c.Providers[k] = v
}

func (s accountStore) GetSetting(k string) (string, error) { return s.get(k) }
func (s accountStore) SetSetting(k, v string) error        { return s.set(k, v) }
func (s accountStore) GetSecret(k string) (string, error)  { return s.get(k) }
func (s accountStore) SetSecret(k, v string) error         { return s.set(k, v) }
func (s accountStore) LogAudit(_, _, _, _ string) error    { return nil }

func (s accountStore) ListUplinks() ([]store.UplinkRow, error) {
	var out []store.UplinkRow
	for _, t := range s.a.config().Tunnels {
		r := store.UplinkRow{Name: t.Name, Conf: t.Conf, Enabled: t.Enabled}
		if ip, ok := wgquick.LocalIP(t.Conf); ok {
			r.LocalIP = ip.String()
		}
		out = append(out, r)
	}
	return out, nil
}

func (s accountStore) CreateUplink(u *store.UplinkRow) (int64, error) {
	conf, err := checked(u.Conf, Extra{})
	if err != nil {
		return 0, err
	}
	s.a.op.Lock()
	defer s.a.op.Unlock()
	return 0, s.a.store(u.Name, conf)
}

func (s accountStore) UpdateUplink(u *store.UplinkRow) error {
	conf, err := checked(u.Conf, Extra{})
	if err != nil {
		return err
	}
	s.a.op.Lock()
	defer s.a.op.Unlock()
	return s.a.change(func(c *Config) error {
		i, err := index(c, u.Name)
		if err == nil {
			c.Tunnels[i].Conf = conf
		}
		return err
	})
}

// managedKey is where the manager keeps its list.
const managedKey = "provider_uplinks"

func managed(c Config) (ms []providers.Managed) {
	_ = json.Unmarshal([]byte(c.Providers[managedKey]), &ms)
	return ms
}

func setManaged(c *Config, ms []providers.Managed) {
	if len(ms) == 0 {
		c.setProvider(managedKey, "")
		return
	}
	b, _ := json.Marshal(ms)
	c.setProvider(managedKey, string(b))
}

func (a *App) tunnelHealth(name string) (up, known bool) {
	r := a.running()
	c := a.config()
	i, err := index(&c, name)
	if r == nil || err != nil || !c.Tunnels[i].Enabled {
		return false, false
	}
	u := r.ups.Get(name)
	return u != nil && u.Healthy(), true
}

// dialProvider reaches a provider's servers: through a tunnel when one works.
// Without one it takes the normal line, because no tunnel could ever start
// otherwise, but not while the user has cut the PC off by hand.
func (a *App) dialProvider(ctx context.Context, network, addr string) (net.Conn, error) {
	if r := a.running(); r != nil && anyHealthy(r.ups) {
		return a.dialTunnel(ctx, network, addr)
	}
	if a.config().Locked {
		return nil, errLocked
	}
	return uplink.DialPhysical(ctx, network, addr)
}

var errLocked = errors.New("Du hast das Internet gesperrt. Gib es zuerst frei oder verbinde dich")

// renewLoop renews keys that run out, while connected.
func (a *App) renewLoop(ctx context.Context, r *running) {
	t := time.NewTicker(providers.RenewEvery)
	defer t.Stop()
	for ctx.Err() == nil {
		if _, _, online := r.net.Info(); online {
			a.accounts.Renew(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Provider is a VPN provider as the page shows it.
type Provider struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Fields    []providers.Field `json:"fields"`
	Account   bool              `json:"account"`        // a login is stored
	User      string            `json:"user,omitempty"` // never a secret
	Stored    []string          `json:"stored"`         // fields that hold a value
	Protocols []string          `json:"protocols"`
}

// Providers lists them.
func (a *App) Providers() []Provider {
	out := []Provider{}
	for _, p := range providers.List() {
		acc, ok := a.accounts.Account(p.ID())
		x := Provider{ID: p.ID(), Name: p.Name(), Account: ok, Stored: []string{}, Fields: []providers.Field{}}
		if ok {
			x.User = acc["username"]
		}
		has := map[string]bool{} // protocol → its part of the login is stored
		split := false
		for _, f := range p.Fields() {
			protos := slices.DeleteFunc(slices.Clone(f.Protos), func(s string) bool { return s == providers.ProtoIPsec })
			if len(f.Protos) > 0 && len(protos) == 0 {
				continue // Lite has no IPsec
			}
			f.Protos = protos
			x.Fields = append(x.Fields, f)
			if acc[f.Key] != "" {
				x.Stored = append(x.Stored, f.Key)
			}
			split = split || len(protos) > 0
			for _, s := range protos {
				has[s] = has[s] || acc[f.Key] != ""
			}
		}
		for _, s := range p.Protocols() {
			if s != providers.ProtoIPsec && (!split || !ok || has[s]) {
				x.Protocols = append(x.Protocols, s)
			}
		}
		out = append(out, x)
	}
	return out
}

// ProviderLogin checks a login at the provider and stores it. A field left
// empty keeps its stored value. The provider may ask for one more thing
// first: then the same login is sent again with the answer.
func (a *App) ProviderLogin(ctx context.Context, id string, in map[string]string) (*providers.Challenge, error) {
	p := providers.All[id]
	if p == nil {
		return nil, errProvider
	}
	stored, _ := a.accounts.Account(id)
	acc := providers.Account{}
	for _, f := range p.Fields() {
		if acc[f.Key] = in[f.Key]; strings.TrimSpace(in[f.Key]) == "" {
			acc[f.Key] = stored[f.Key]
		}
	}
	for _, k := range []string{providers.AnswerOTP, providers.AnswerCaptcha, providers.AnswerCaptchaID} {
		if in[k] != "" {
			acc[k] = in[k]
		}
	}
	err := a.accounts.SetAccount(ctx, id, acc)
	var c *providers.Challenge
	if errors.As(err, &c) {
		return c, nil
	}
	return nil, inGerman(err)
}

var errProvider = errors.New("Diesen Anbieter gibt es nicht")

// ProviderLogout forgets a login; its tunnels stay.
func (a *App) ProviderLogout(id string) { a.accounts.ClearAccount(id) }

// ProviderLocations lists countries and cities.
func (a *App) ProviderLocations(ctx context.Context, id string) ([]providers.Location, error) {
	p := providers.All[id]
	if p == nil {
		return nil, errProvider
	}
	l, err := p.Locations(ctx)
	return l, inGerman(err)
}

// ProviderServers lists servers of a place, best first.
func (a *App) ProviderServers(ctx context.Context, id string, q providers.CreateRequest) ([]providers.Server, error) {
	p := providers.All[id]
	if p == nil {
		return nil, errProvider
	}
	s, err := p.Servers(ctx, q.Country, q.City, q.Proto, 50)
	return s, inGerman(err)
}

// ProviderAdd makes tunnels.
func (a *App) ProviderAdd(ctx context.Context, id string, q providers.CreateRequest) ([]providers.Created, error) {
	if q.Proto == providers.ProtoIPsec {
		return nil, errors.New("MPVPN Lite kann kein IPsec")
	}
	made, err := a.accounts.Create(ctx, id, q)
	for i := range made {
		if made[i].Error != "" {
			made[i].Error = german(made[i].Error)
		}
	}
	return made, inGerman(err)
}

func inGerman(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errLocked) {
		return errLocked
	}
	return errors.New(german(err.Error()))
}

// The assistant is shared with MPVPN and speaks English.
var phrases = []struct {
	re *regexp.Regexp
	de string
}{
	{regexp.MustCompile(`.*Du hast das Internet gesperrt.*`), errLocked.Error()},
	{regexp.MustCompile(`(?:Mehr als|Einstellungen|Zertifikate|OpenVPN-Datei|Zeile|Diese).*`), "$0"}, // our own
	{regexp.MustCompile(`.*the provider rejected the login.*`), "Der Anbieter lehnt den Zugang ab. Stimmen die Angaben, und läuft das Abo noch?"},
	{regexp.MustCompile(`.*the login has to be renewed.*`), "Der Anbieter kennt die Anmeldung nicht mehr. Speichere den Zugang noch einmal; das zählt dort als neues Gerät, das alte kannst du im Konto entfernen."},
	{regexp.MustCompile(`IVPN: too many devices.*`), "Bei IVPN sind zu viele Geräte angemeldet. Melde im IVPN-Konto eines ab und versuche es noch einmal."},
	{regexp.MustCompile(`IVPN asks for a captcha but sent no picture.*`), "IVPN verlangt ein Captcha, hat aber kein Bild geschickt. Versuche es später noch einmal."},
	{regexp.MustCompile(`IVPN: the account ID looks like (\S+)`), "Die Konto-ID von IVPN sieht so aus: $1"},
	{regexp.MustCompile(`Mullvad: the account number has 16 digits`), "Die Kontonummer von Mullvad hat 16 Ziffern"},
	{regexp.MustCompile(`Mullvad: .*(?i:too many|limit|maximum).*`), "Bei Mullvad sind schon alle Geräteplätze belegt. Entferne im Mullvad-Konto ein Gerät und versuche es noch einmal."},
	{regexp.MustCompile(`NordVPN: no WireGuard .*`), "NordVPN hat keinen WireGuard-Schlüssel geschickt. Läuft das Abo noch?"},
	{regexp.MustCompile(`(\w+): the private key is not a WireGuard key.*`), "Das ist kein privater WireGuard-Schlüssel (44 Zeichen)"},
	{regexp.MustCompile(`(\w+): the service credentials need user name and password`), "Für OpenVPN brauchst du Benutzername und Passwort"},
	{regexp.MustCompile(`(\w+): enter the WireGuard private key and/or.*`), "Bitte den privaten WireGuard-Schlüssel oder die Zugangsdaten für OpenVPN eintragen"},
	{regexp.MustCompile(`(.+): (?:enter the login|\w+ missing|store the login first|no login stored)`), "$1: Bitte zuerst den Zugang eintragen"},
	{regexp.MustCompile(`(\S+(?: Internet Access)?) has no .*`), "$1 hat dort keinen passenden Server"},
	{regexp.MustCompile(`(\S+): (?:server|location) (\S+) is not offered any more`), "$1 bietet den Server $2 nicht mehr an"},
	{regexp.MustCompile(`the chosen servers are not offered any more.*`), "Den gewählten Server gibt es nicht mehr. Lade die Liste neu."},
	{regexp.MustCompile(`(?s).*(?:dial tcp|no such host|i/o timeout|deadline exceeded|connection re|TLS handshake|EOF|no uplink).*`), "Der Anbieter ist gerade nicht erreichbar. Versuche es noch einmal. ($0)"},
	{regexp.MustCompile(`(.*): HTTP (\d+)`), "$1 antwortet mit Fehler $2. Versuche es später noch einmal."},
}

func german(e string) string {
	for _, p := range phrases {
		if m := p.re.FindStringSubmatchIndex(e); m != nil && m[0] == 0 && m[1] == len(e) {
			return string(p.re.ExpandString(nil, p.de, e, m))
		}
	}
	return fmt.Sprintf("Der Anbieter meldet: %s", e)
}
