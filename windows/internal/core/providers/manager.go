package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/store"
	"github.com/KevinGandalf/mpvpn-win/internal/core/wgquick"
)

// Managed is an uplink the assistant created and keeps up to date.
type Managed struct {
	Uplink       string    `json:"uplink"`
	Provider     string    `json:"provider"`
	Country      string    `json:"country"`
	CityID       string    `json:"city_id,omitempty"`
	City         string    `json:"city,omitempty"`
	Proto        string    `json:"proto,omitempty"` // wireguard (default), openvpn_udp, openvpn_tcp
	Entry        string    `json:"entry,omitempty"` // Mullvad multihop: entry relay or place
	Server       string    `json:"server"`          // host / CN
	ServerIP     string    `json:"server_ip"`       // address the uplink connects to
	RefreshHours int       `json:"refresh_hours"`
	LastRefresh  time.Time `json:"last_refresh"`
	LastAttempt  time.Time `json:"last_attempt,omitzero"`
	LastError    string    `json:"last_error,omitempty"`
}

// Store is what the manager needs from the admin database.
type Store interface {
	GetSetting(key string) (string, error)
	SetSetting(key, value string) error
	GetSecret(key string) (string, error)
	SetSecret(key, value string) error
	ListUplinks() ([]store.UplinkRow, error)
	CreateUplink(u *store.UplinkRow) (int64, error)
	UpdateUplink(u *store.UplinkRow) error
	LogAudit(action, entity, entityID, details string) error
}

const settingKey = "provider_uplinks"

// Manager keeps accounts and the uplinks made from them.
type Manager struct {
	mu       sync.Mutex
	db       Store
	onChange func()
	healthy  func(name string) (healthy, known bool)
	down     map[string]int // consecutive checks an uplink was down
}

// NewManager: onChange applies changed uplinks (live apply), healthy
// reports an uplink's state.
func NewManager(db Store, onChange func(), healthy func(string) (bool, bool)) *Manager {
	return &Manager{db: db, onChange: onChange, healthy: healthy, down: map[string]int{}}
}

func secretKey(id, field string) string { return "provider_" + id + "_" + field }

// Account returns the stored credentials of a provider.
func (m *Manager) Account(id string) (Account, bool) {
	p := All[id]
	if p == nil {
		return nil, false
	}
	a := Account{}
	set, any := true, false
	for _, f := range p.Fields() {
		v, _ := m.db.GetSecret(secretKey(id, f.Key))
		if v == "" && !f.Optional {
			set = false
		}
		any = any || v != ""
		a[f.Key] = v
	}
	for _, k := range internalKeys {
		if v, _ := m.db.GetSecret(secretKey(id, k)); v != "" {
			a[k] = v
		}
	}
	return a, set && any
}

// SetAccount checks the credentials with the provider and stores them
// (encrypted in the admin database).
//
// If the same login gets a new account-wide key (IVPN logins from before the
// post-quantum exchange), the provider's uplinks move to it.
func (m *Manager) SetAccount(ctx context.Context, id string, a Account) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := All[id]
	if p == nil {
		return fmt.Errorf("unknown provider %q", id)
	}
	any := false
	for _, f := range p.Fields() {
		a[f.Key] = strings.TrimSpace(a[f.Key])
		if a[f.Key] == "" && !f.Optional {
			return fmt.Errorf("%s: %s missing", p.Name(), f.Key)
		}
		any = any || a[f.Key] != ""
	}
	if !any {
		return fmt.Errorf("%s: enter the login", p.Name())
	}
	// an account key of an earlier check is reused (no new device) – but
	// only for the same login: another account registers its own key
	same := true
	for _, f := range p.Fields() {
		if old, _ := m.db.GetSecret(secretKey(id, f.Key)); old != a[f.Key] {
			same = false
		}
	}
	oldKey, _ := m.db.GetSecret(secretKey(id, "_wgkey"))
	for _, k := range internalKeys {
		if v, _ := m.db.GetSecret(secretKey(id, k)); v != "" && a[k] == "" && same {
			a[k] = v
		}
	}
	got, err := p.CheckAccount(ctx, a)
	if err != nil {
		return err
	}
	for _, f := range p.Fields() {
		if err := m.db.SetSecret(secretKey(id, f.Key), got[f.Key]); err != nil {
			return err
		}
	}
	if err := m.saveInternal(id, got); err != nil {
		return err
	}
	_ = m.db.LogAudit("update", "provider", id, "account stored")
	if same && oldKey != "" && got["_wgkey"] != oldKey {
		m.renewAllLocked(ctx, id, oldKey)
	}
	return nil
}

func (m *Manager) saveInternal(id string, a Account) error {
	for _, k := range internalKeys {
		if err := m.db.SetSecret(secretKey(id, k), a[k]); err != nil {
			return err
		}
	}
	return nil
}

// rotateLocked replaces the account-wide key and stores it.
func (m *Manager) rotateLocked(ctx context.Context, p Provider, r rotator) error {
	a, ok := m.Account(p.ID())
	if !ok {
		return fmt.Errorf("%s: no login stored", p.Name())
	}
	// The uplinks need the server list right after the change: without it
	// they would stay on a key the provider is about to drop.
	if _, err := p.Locations(ctx); err != nil {
		return err
	}
	got, err := r.Rotate(ctx, a)
	if errors.Is(err, ErrSession) {
		// storing the login again then opens a new session
		_ = m.db.SetSecret(secretKey(p.ID(), "_session"), "")
	}
	if err != nil {
		return err
	}
	if err := m.saveInternal(p.ID(), got); err != nil {
		return err
	}
	_ = m.db.LogAudit("update", "provider", p.ID(), "account key replaced")
	return nil
}

// renewAllLocked writes the profiles of all managed uplinks of a provider
// again, after its account-wide key changed from oldKey. Uplinks that still
// have the old key then (no longer managed, or their server is not offered
// any more) get the new one in place: the provider drops the old key.
func (m *Manager) renewAllLocked(ctx context.Context, id, oldKey string) (changed bool) {
	ms := m.listLocked()
	for i := range ms {
		x := &ms[i]
		if x.Provider != id {
			continue
		}
		x.LastAttempt = time.Now().UTC()
		c, err := m.renew(ctx, x)
		if err != nil {
			x.LastError = err.Error()
			slog.Warn("provider: renewal failed", "uplink", x.Uplink, "provider", id, "error", err)
			continue
		}
		x.LastError, x.LastRefresh = "", time.Now().UTC()
		changed = changed || c
	}
	_ = m.saveLocked(ms)
	if a, ok := m.Account(id); ok && oldKey != "" {
		ups, _ := m.db.ListUplinks()
		for i := range ups {
			u := &ups[i]
			if PrivateKeyOf(u.Conf) != oldKey {
				continue
			}
			u.Conf, u.LocalIP = swapAccountKey(u.Conf, a), a["_addr"]
			if err := m.db.UpdateUplink(u); err != nil {
				slog.Warn("provider: key change failed", "uplink", u.Name, "provider", id, "error", err)
				continue
			}
			changed = true
		}
	}
	slog.Info("provider: uplinks moved to the new account key", "provider", id)
	if changed && m.onChange != nil {
		go m.onChange()
	}
	return changed
}

// swapAccountKey puts the account's key, address and PSK into a profile and
// leaves everything else as it is.
func swapAccountKey(conf string, a Account) string {
	var out []string
	for _, l := range strings.Split(conf, "\n") {
		k, _, _ := strings.Cut(l, "=")
		switch k = strings.ToLower(strings.TrimSpace(k)); {
		case k == "privatekey":
			l = "PrivateKey = " + a["_wgkey"]
		case k == "address":
			l = "Address = " + a["_addr"] + "/32"
		case k == "presharedkey" || strings.HasPrefix(strings.TrimSpace(l), wgquick.PQMark):
			continue
		case k == "publickey" && a["_psk"] != "":
			out = append(out, l, wgquick.PQMark+ivpnKEM)
			l = "PresharedKey = " + a["_psk"]
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// ClearAccount forgets the credentials (the uplinks stay, but are no longer
// renewed).
func (m *Manager) ClearAccount(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := All[id]; p != nil {
		for _, f := range p.Fields() {
			_ = m.db.SetSecret(secretKey(id, f.Key), "")
		}
		for _, k := range internalKeys {
			_ = m.db.SetSecret(secretKey(id, k), "")
		}
		_ = m.db.LogAudit("delete", "provider", id, "account removed")
	}
}

// List returns the managed uplinks (entries whose uplink was deleted are dropped).
func (m *Manager) List() []Managed {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listLocked()
}

func (m *Manager) listLocked() []Managed {
	raw, _ := m.db.GetSetting(settingKey)
	var ms []Managed
	_ = json.Unmarshal([]byte(raw), &ms)
	ups, err := m.db.ListUplinks()
	if err != nil {
		return ms
	}
	have := map[string]bool{}
	for _, u := range ups {
		have[u.Name] = true
	}
	out := ms[:0]
	for _, x := range ms {
		if have[x.Uplink] {
			out = append(out, x)
		}
	}
	if out == nil {
		out = []Managed{}
	}
	return out
}

func (m *Manager) saveLocked(ms []Managed) error {
	b, _ := json.Marshal(ms)
	return m.db.SetSetting(settingKey, string(b))
}

var nameJunk = regexp.MustCompile(`[^a-z0-9-]+`)

func uplinkName(prefix, host string, taken map[string]bool) string {
	h := strings.ToLower(strings.SplitN(host, ".", 2)[0])
	base := nameJunk.ReplaceAllString(prefix+"-"+h, "-")
	base = strings.Trim(base, "-")
	if len(base) > 40 {
		base = base[:40]
	}
	n := base
	for i := 2; taken[n]; i++ {
		n = fmt.Sprintf("%s-%d", base, i)
	}
	taken[n] = true
	return n
}

var shortID = map[string]string{"nordvpn": "nord", "pia": "pia", "mullvad": "mullvad", "ivpn": "ivpn", "azirevpn": "azire", "surfshark": "surfshark", "airvpn": "air"}

// CreateRequest selects servers for new uplinks.
type CreateRequest struct {
	Country      string   `json:"country"`
	City         string   `json:"city"`
	Proto        string   `json:"proto"`   // "" = the provider's first protocol
	Servers      []string `json:"servers"` // hosts; empty = the best Count
	Count        int      `json:"count"`
	RefreshHours *int     `json:"refresh_hours"`
	// Entry (Mullvad multihop): enter at this relay or place ("se", "se-sto"),
	// exit at the chosen servers.
	Entry string `json:"entry"`
}

// Created is the result for one server.
type Created struct {
	Uplink string `json:"uplink,omitempty"`
	Server string `json:"server"`
	City   string `json:"city,omitempty"`
	Error  string `json:"error,omitempty"`
}

// keepSharedKey stores the account-wide WireGuard key a provider registered
// while building conf (Mullvad, IVPN, AzireVPN: one key for all uplinks).
func (m *Manager) keepSharedKey(id string, a Account, conf string) {
	if _, ok := All[id].(interface{ SharedKey() bool }); !ok || a["_wgkey"] != "" {
		return
	}
	if k := PrivateKeyOf(conf); k != "" {
		a["_wgkey"] = k
		_ = m.db.SetSecret(secretKey(id, "_wgkey"), k)
		if ip, ok := wgquick.LocalIP(conf); ok {
			a["_addr"] = ip.String()
			_ = m.db.SetSecret(secretKey(id, "_addr"), ip.String())
		}
	}
}

// Create makes one uplink per selected server.
func (m *Manager) Create(ctx context.Context, id string, r CreateRequest) ([]Created, error) {
	p := All[id]
	if p == nil {
		return nil, fmt.Errorf("unknown provider %q", id)
	}
	a, ok := m.Account(id)
	if !ok {
		return nil, fmt.Errorf("%s: store the login first", p.Name())
	}
	if r.Count <= 0 {
		r.Count = 1
	}
	if r.Count > 10 {
		r.Count = 10
	}
	if r.Proto == "" {
		r.Proto = p.Protocols()[0]
	}
	if r.Entry = strings.TrimSpace(r.Entry); r.Entry != "" && id != "mullvad" {
		return nil, fmt.Errorf("%s has no multihop", p.Name())
	}
	okProto := false
	for _, x := range p.Protocols() {
		okProto = okProto || x == r.Proto
	}
	if !okProto {
		return nil, fmt.Errorf("%s does not offer %s", p.Name(), r.Proto)
	}
	all, err := p.Servers(ctx, r.Country, r.City, r.Proto, 50)
	if err != nil {
		return nil, err
	}
	var pick []Server
	if len(r.Servers) > 0 {
		want := map[string]bool{}
		for _, s := range r.Servers {
			want[s] = true
		}
		for _, s := range all {
			if want[s.Host] {
				pick = append(pick, s)
			}
		}
		if len(pick) == 0 {
			return nil, errors.New("the chosen servers are not offered any more – reload the list")
		}
	} else {
		pick = all
		if len(pick) > r.Count {
			pick = pick[:r.Count]
		}
	}
	hours := int(p.RefreshEvery().Hours())
	if r.RefreshHours != nil && *r.RefreshHours >= 0 {
		hours = *r.RefreshHours
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ups, err := m.db.ListUplinks()
	if err != nil {
		return nil, err
	}
	taken := map[string]bool{"direct": true}
	for _, u := range ups {
		taken[u.Name] = true
	}
	ms := m.listLocked()
	var out []Created
	created := 0
	for _, s := range pick {
		res := Created{Server: s.Host, City: s.City}
		s.Proto = r.Proto
		s.Entry = r.Entry
		conf, err := p.Config(ctx, a, s, "")
		if err != nil {
			res.Error = err.Error()
			out = append(out, res)
			continue
		}
		m.keepSharedKey(id, a, conf)
		host := strings.SplitN(s.Host, ".", 2)[0]
		if r.Proto != ProtoWireGuard {
			host += "-" + strings.TrimPrefix(r.Proto, "openvpn_")
		}
		if r.Entry != "" {
			e := strings.SplitN(r.Entry, ".", 2)[0]
			if parts := strings.Split(e, "-"); len(parts) >= 2 {
				e = parts[0] + "-" + parts[1]
			}
			host += "-via-" + e
		}
		name := uplinkName(shortID[id], host, taken)
		row := &store.UplinkRow{Name: name, Conf: conf, Weight: 100, Enabled: true}
		if ip, ok := wgquick.LocalIP(conf); ok {
			row.LocalIP = ip.String()
		}
		if _, err := m.db.CreateUplink(row); err != nil {
			res.Error = err.Error()
			out = append(out, res)
			continue
		}
		res.Uplink = name
		ms = append(ms, Managed{Uplink: name, Provider: id, Proto: r.Proto, Entry: r.Entry, Country: strings.ToUpper(r.Country), CityID: s.CityID, City: s.City,
			Server: s.Host, ServerIP: s.IP, RefreshHours: hours, LastRefresh: time.Now().UTC()})
		created++
		out = append(out, res)
	}
	if created > 0 {
		if err := m.saveLocked(ms); err != nil {
			return out, err
		}
		_ = m.db.LogAudit("create", "provider", id, fmt.Sprintf("%d uplinks", created))
		if m.onChange != nil {
			go m.onChange()
		}
	}
	return out, nil
}

// SetRefresh changes the renewal period of a managed uplink (0 = never).
func (m *Manager) SetRefresh(uplink string, hours int) error {
	if hours < 0 || hours > 24*30 {
		return errors.New("refresh: 0 (never) to 720 hours")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ms := m.listLocked()
	for i := range ms {
		if ms[i].Uplink == uplink {
			ms[i].RefreshHours = hours
			return m.saveLocked(ms)
		}
	}
	return fmt.Errorf("uplink %q is not managed by the provider assistant", uplink)
}

// Forget stops managing an uplink (the uplink itself stays).
func (m *Manager) Forget(uplink string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ms := m.listLocked()
	out := ms[:0]
	for _, x := range ms {
		if x.Uplink != uplink {
			out = append(out, x)
		}
	}
	_ = m.saveLocked(out)
}

// Refresh renews one managed uplink now: log in again, register the key
// again and store the profile when it changed. It reports whether it did.
// Where the provider has one replaceable key for the account (IVPN), the key
// is replaced and all its uplinks move to it.
func (m *Manager) Refresh(ctx context.Context, uplink string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.refreshLocked(ctx, uplink, true)
}

// refreshLocked: rotate=false leaves the account-wide key alone (one uplink
// is down – no reason to restart the others).
func (m *Manager) refreshLocked(ctx context.Context, uplink string, rotate bool) (bool, error) {
	ms := m.listLocked()
	idx := -1
	for i := range ms {
		if ms[i].Uplink == uplink {
			idx = i
		}
	}
	if idx < 0 {
		return false, fmt.Errorf("uplink %q is not managed by the provider assistant", uplink)
	}
	x := &ms[idx]
	x.LastAttempt = time.Now().UTC()
	if r, ok := All[x.Provider].(rotator); ok && rotate {
		oldKey, _ := m.db.GetSecret(secretKey(x.Provider, "_wgkey"))
		if err := m.rotateLocked(ctx, All[x.Provider], r); err != nil {
			x.LastError = err.Error()
			slog.Warn("provider: key change failed", "uplink", uplink, "provider", x.Provider, "error", err)
			_ = m.saveLocked(ms)
			return false, err
		}
		return m.renewAllLocked(ctx, x.Provider, oldKey), nil
	}
	changed, err := m.renew(ctx, x)
	if err != nil {
		x.LastError = err.Error()
		slog.Warn("provider: renewal failed", "uplink", uplink, "provider", x.Provider, "error", err)
	} else {
		x.LastError, x.LastRefresh = "", time.Now().UTC()
		slog.Info("provider: uplink renewed", "uplink", uplink, "provider", x.Provider, "changed", changed)
	}
	_ = m.saveLocked(ms)
	if changed && m.onChange != nil {
		go m.onChange()
	}
	return changed, err
}

func (m *Manager) renew(ctx context.Context, x *Managed) (bool, error) {
	p := All[x.Provider]
	if p == nil {
		return false, fmt.Errorf("unknown provider %q", x.Provider)
	}
	a, ok := m.Account(x.Provider)
	if !ok {
		return false, fmt.Errorf("%s: no login stored", p.Name())
	}
	ups, err := m.db.ListUplinks()
	if err != nil {
		return false, err
	}
	var row *store.UplinkRow
	for i := range ups {
		if ups[i].Name == x.Uplink {
			row = &ups[i]
		}
	}
	if row == nil {
		return false, fmt.Errorf("uplink %q is gone", x.Uplink)
	}
	priv := PrivateKeyOf(row.Conf)
	proto := x.Proto
	if proto == "" {
		proto = ProtoWireGuard
	}
	conf, err := p.Config(ctx, a, Server{Host: x.Server, IP: x.ServerIP, Country: x.Country, CityID: x.CityID, City: x.City, Proto: proto, Entry: x.Entry}, priv)
	if err != nil && !errors.Is(err, ErrAuth) && x.CityID != "" {
		// the server itself may be gone: another one of the same place
		if alt, lerr := p.Servers(ctx, x.Country, x.CityID, proto, 10); lerr == nil {
			tried := 0
			for _, s := range alt {
				if s.Host == x.Server || tried >= 3 {
					continue
				}
				tried++
				s.Entry = x.Entry
				if c2, e2 := p.Config(ctx, a, s, priv); e2 == nil {
					slog.Info("provider: moved to another server of the same place", "uplink", x.Uplink, "from", x.Server, "to", s.Host)
					conf, err, x.Server, x.ServerIP = c2, nil, s.Host, s.IP
					break
				}
			}
		}
	}
	if err != nil {
		return false, err
	}
	if norm(conf) == norm(row.Conf) {
		return false, nil
	}
	row.Conf = conf
	if ip, ok := wgquick.LocalIP(conf); ok {
		row.LocalIP = ip.String()
	}
	return true, m.db.UpdateUplink(row)
}

func norm(conf string) string {
	var out []string
	for _, l := range strings.Split(conf, "\n") {
		if l = strings.Join(strings.Fields(l), " "); l != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

const (
	checkEvery = 5 * time.Minute
	downChecks = 2                // checks in a row an uplink must be down
	retryAfter = 10 * time.Minute // between renewals of a down uplink
)

// Run renews due uplinks until ctx ends: every RefreshHours, and right away
// when an uplink with renewal has been down for two checks.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(checkEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.tick(ctx)
		}
	}
}

func (m *Manager) tick(ctx context.Context) {
	rotated := map[string]bool{} // providers whose uplinks were all just renewed
	for _, x := range m.List() {
		if x.RefreshHours <= 0 || rotated[x.Provider] {
			continue
		}
		due := time.Since(x.LastRefresh) >= time.Duration(x.RefreshHours)*time.Hour
		m.mu.Lock()
		if h, known := m.healthy(x.Uplink); known && !h {
			m.down[x.Uplink]++
		} else {
			m.down[x.Uplink] = 0
		}
		stuck := m.down[x.Uplink] >= downChecks && time.Since(x.LastAttempt) >= retryAfter
		m.mu.Unlock()
		if due || stuck {
			rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			m.mu.Lock()
			_, _ = m.refreshLocked(rctx, x.Uplink, due)
			if _, ok := All[x.Provider].(rotator); ok && due {
				rotated[x.Provider] = true // done, or failed for all alike
			}
			m.mu.Unlock()
			cancel()
		}
	}
}

// CreateSOCKS adds SOCKS5 proxy uplinks for Mullvad relays: they are reached
// through the Mullvad tunnel via (an uplink name) and exit at their relay.
// relays are hostnames from SOCKSRelays (country/city pick them).
func (m *Manager) CreateSOCKS(ctx context.Context, via, country, city string, relays []string, count int) ([]Created, error) {
	if strings.TrimSpace(via) == "" {
		return nil, errors.New("choose the Mullvad uplink the proxy is reached through")
	}
	all, err := SOCKSRelays(ctx, country, city)
	if err != nil {
		return nil, err
	}
	var pick []Server
	if len(relays) > 0 {
		want := map[string]bool{}
		for _, r := range relays {
			want[r] = true
		}
		for _, s := range all {
			if want[s.ID] {
				pick = append(pick, s)
			}
		}
	} else {
		if count <= 0 {
			count = 1
		}
		pick = all
		if len(pick) > count {
			pick = pick[:count]
		}
	}
	if len(pick) == 0 {
		return nil, errors.New("the chosen proxies are not offered any more – reload the list")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ups, err := m.db.ListUplinks()
	if err != nil {
		return nil, err
	}
	taken := map[string]bool{"direct": true}
	found := false
	for _, u := range ups {
		taken[u.Name] = true
		found = found || u.Name == via
	}
	if !found {
		return nil, fmt.Errorf("uplink %q does not exist", via)
	}
	var out []Created
	n := 0
	for _, s := range pick {
		host := strings.Replace(s.ID, "-wg-", "-", 1) // se-sto-wg-001 → se-sto-001
		name := uplinkName("mullvad-socks", host, taken)
		conf := "[SOCKS5]\nServer = " + s.Host + "\nVia = " + via + "\n"
		res := Created{Server: s.Host, City: s.City}
		if _, err := m.db.CreateUplink(&store.UplinkRow{Name: name, Conf: conf, Weight: 100, Enabled: true}); err != nil {
			res.Error = err.Error()
		} else {
			res.Uplink = name
			n++
		}
		out = append(out, res)
	}
	if n > 0 {
		_ = m.db.LogAudit("create", "provider", "mullvad-socks", fmt.Sprintf("%d SOCKS5 uplinks via %s", n, via))
		if m.onChange != nil {
			go m.onChange()
		}
	}
	return out, nil
}
