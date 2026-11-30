package control

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/limiter"
	"github.com/KevinGandalf/mpvpn-Full/internal/stack"
	"github.com/KevinGandalf/mpvpn-Full/internal/store"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

type Controller struct {
	Set     *uplink.Set
	Limiter *limiter.Limiter
	Health  config.HealthConfig
	TUNMTU  int
	// OnHealth receives up/down events of uplinks started by SyncUplinks, the
	// same callback main uses for the uplinks it starts itself.
	OnHealth uplink.HealthEventCallback
	hashes   map[string]string
	// mu serialises all changes: two admin requests applying at the same time
	// used to crash the process (concurrent map writes) and start tunnels twice.
	mu sync.Mutex
	// locked is set by Lockdown (panic): no uplink is ever started again by
	// this process.
	locked bool
}

// Lockdown closes every uplink and stops all further starts. It takes the
// controller lock, so a SyncUplinks that is building tunnels right now (at
// startup, or a live-apply) finishes first and its tunnels are closed too.
func (c *Controller) Lockdown() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.locked = true
	for _, u := range c.Set.Snapshot() {
		if err := u.Close(); err != nil {
			slog.Error("lockdown: uplink close error", "uplink", u.Name(), "error", err)
		}
	}
	c.Set.Replace(nil)
	c.hashes = map[string]string{}
}

// weighted is implemented by uplinks whose weight can change without a restart.
type weighted interface{ SetWeight(int) }

func New(set *uplink.Set, lim *limiter.Limiter, health config.HealthConfig, tunMTU int) *Controller {
	return &Controller{
		Set:     set,
		Limiter: lim,
		Health:  health,
		TUNMTU:  tunMTU,
		hashes:  map[string]string{},
	}
}

func (c *Controller) SeedFromYAML(db *store.Store, cfg *config.Config) error {
	if db.HasUplinks() {
		return nil
	}
	for _, u := range cfg.Uplinks {
		row := &store.UplinkRow{
			Name:    u.Name,
			Weight:  u.Weight,
			Conf:    u.Conf,
			LocalIP: u.LocalIP.String(),
			MTU:     u.MTU,
			Enabled: true,
		}
		if _, err := db.CreateUplink(row); err != nil {
			return fmt.Errorf("seed uplink %s: %w", u.Name, err)
		}
	}
	for i, r := range cfg.Rules {
		row := &store.RuleRow{
			Priority:   i,
			SrcIP:      r.Match.SrcIP,
			DstIP:      r.Match.DstIP,
			Domain:     r.Match.Domain,
			DstPort:    int(r.Match.DstPort),
			Proto:      int(r.Match.Proto),
			UplinkName: r.Uplink,
			Enabled:    true,
		}
		if _, err := db.CreateRule(row); err != nil {
			return fmt.Errorf("seed rule: %w", err)
		}
	}
	for _, l := range cfg.Lists {
		row := &store.ListRow{
			Name: l.Name, UplinkName: l.Uplink, Priority: l.Priority,
			Template: l.Template, Services: l.Services,
			Domains: l.Domains, IPs: l.IPs, Overrides: l.Overrides, Enabled: true,
		}
		if _, err := db.CreateList(row); err != nil {
			return fmt.Errorf("seed list %s: %w", l.Name, err)
		}
	}
	_ = db.SetSetting("strategy", cfg.Strategy)
	slog.Info("control: seeded database from config.yaml")
	return nil
}

// SyncUplinks makes the running uplink set match the database. Unchanged
// tunnels keep running (a weight change is applied live). A changed tunnel is
// rebuilt and swapped in only once the new one is up; if it fails, the old one
// keeps serving and the error is reported. The set is always updated, so one
// bad row never leaves closed or orphaned tunnels behind.
func (c *Controller) SyncUplinks(db *store.Store) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.locked || stack.Panicked() {
		slog.Warn("panic lockdown active: uplinks are not rebuilt – restart the mpvpn service to recover")
		return nil
	}
	rows, err := db.ListUplinks()
	if err != nil {
		return err
	}

	current := map[string]uplink.Uplink{}
	for _, u := range c.Set.Snapshot() {
		current[u.Name()] = u
	}

	var keep []uplink.Uplink
	var errs []error

	for _, row := range rows {
		if !row.Enabled {
			continue
		}
		existing, running := current[row.Name]
		delete(current, row.Name) // handled here; whatever is left gets removed
		mtu := c.effectiveMTU(row.MTU)
		h := confHash(row.Name, row.Conf, row.LocalIP, mtu, row.PQ)
		if running && c.hashes[row.Name] == h {
			if w, ok := existing.(weighted); ok {
				w.SetWeight(row.Weight)
			}
			keep = append(keep, existing)
			continue
		}
		wg, err := c.start(row, mtu)
		if err != nil {
			errs = append(errs, fmt.Errorf("uplink %s: %w", row.Name, err))
			if running {
				slog.Warn("control: keeping previous uplink config", "name", row.Name, "error", err)
				keep = append(keep, existing)
			}
			continue
		}
		if running {
			_ = existing.Close()
		}
		c.hashes[row.Name] = h
		keep = append(keep, wg)
		slog.Info("control: uplink applied", "name", row.Name)
	}

	for name, u := range current {
		slog.Info("control: removing uplink", "name", name)
		_ = u.Close()
		delete(c.hashes, name)
	}

	c.Set.Replace(keep)
	return errors.Join(errs...)
}

// StartMissing starts the uplinks from list that are not running (used without
// the admin database, where SyncUplinks has no rows to work from). Running
// uplinks are left alone. It returns the errors of those that still fail.
func (c *Controller) StartMissing(list []config.UplinkConfig) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.locked || stack.Panicked() {
		return nil
	}
	running := map[string]bool{}
	for _, u := range c.Set.Snapshot() {
		running[u.Name()] = true
	}
	var errs []error
	for _, u := range list {
		if running[u.Name] {
			continue
		}
		row := store.UplinkRow{Name: u.Name, Weight: u.Weight, Conf: u.Conf, LocalIP: u.LocalIP.String(), MTU: u.MTU, Enabled: true, PQ: u.PQ}
		mtu := c.effectiveMTU(u.MTU)
		wg, err := c.start(row, mtu)
		if err != nil {
			errs = append(errs, fmt.Errorf("uplink %s: %w", u.Name, err))
			continue
		}
		c.hashes[u.Name] = confHash(row.Name, row.Conf, row.LocalIP, mtu, row.PQ)
		c.Set.Replace(append(c.Set.Snapshot(), wg))
		slog.Info("control: uplink started after retry", "name", u.Name)
	}
	return errors.Join(errs...)
}

// SetHealth changes the health-check settings used for new and restarted uplinks.
func (c *Controller) SetHealth(h config.HealthConfig) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.Health == h {
		return false
	}
	c.Health = h
	return true
}

// RestartHealth restarts the health checks of all running uplinks with the
// current c.Health (after the probe or interval was changed in the admin UI).
func (c *Controller) RestartHealth() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, u := range c.Set.Snapshot() {
		if ch, ok := u.(uplink.Checked); ok {
			uplink.StartHealthWithCallback(ch, c.Health.Probe, c.Health.Interval, c.Health.Timeout, c.Health.FailThreshold, c.OnHealth)
		}
	}
}

func (c *Controller) start(row store.UplinkRow, mtu int) (uplink.Checked, error) {
	var ip netip.Addr
	if row.LocalIP != "" {
		var err error
		if ip, err = netip.ParseAddr(row.LocalIP); err != nil {
			return nil, fmt.Errorf("local_ip: %w", err)
		}
	}
	wg, err := uplink.New(row.Name, row.Conf, ip, mtu, row.Weight, row.PQ)
	if err != nil {
		return nil, err
	}
	uplink.StartHealthWithCallback(wg, c.Health.Probe, c.Health.Interval, c.Health.Timeout, c.Health.FailThreshold, c.OnHealth)
	if c.Limiter != nil {
		c.Limiter.Ensure(row.Name)
	}
	return wg, nil
}

func (c *Controller) effectiveMTU(mtu int) int {
	if mtu == 0 {
		return c.TUNMTU
	}
	return mtu
}

// RememberYAML records the uplinks main started from the config file, so the
// first SyncUplinks recognises them as unchanged instead of rebuilding them.
func (c *Controller) RememberYAML(list []config.UplinkConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, u := range list {
		c.hashes[u.Name] = confHash(u.Name, u.Conf, u.LocalIP.String(), c.effectiveMTU(u.MTU), u.PQ)
	}
}

// confHash identifies everything that needs a tunnel rebuild when it changes.
// The weight is left out on purpose: it is applied to the running uplink.
func confHash(name, conf, localIP string, mtu int, pq bool) string {
	return hashString(fmt.Sprintf("%s|%s|%s|%d|%v", name, conf, localIP, mtu, pq))
}

func hashString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
