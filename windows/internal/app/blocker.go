package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/sinkhole"
	"github.com/KevinGandalf/mpvpn-win/internal/core/uplink"
	"github.com/KevinGandalf/mpvpn-win/internal/winsys"
)

// The ad blocker (internal/core/sinkhole, from MPVPN). Its lists are fetched
// through a tunnel only, its counts stay in memory.

// BlockerStatus is the page's section.
type BlockerStatus struct {
	Enabled   bool                 `json:"enabled"`
	Connected bool                 `json:"connected"`
	Lists     []string             `json:"lists"`
	Allow     []string             `json:"allow"`
	Deny      []string             `json:"deny"`
	Presets   []sinkhole.Preset    `json:"presets"`
	State     sinkhole.Status      `json:"state"`
	Total     uint64               `json:"total"`
	Blocked   uint64               `json:"blocked"`
	Recent    []sinkhole.NameCount `json:"recent"`
}

// BlockerEdit changes the settings that are not nil.
type BlockerEdit struct {
	Enabled *bool     `json:"enabled"`
	Lists   *[]string `json:"lists"`
	Allow   *string   `json:"allow"` // pasted text
	Deny    *string   `json:"deny"`

	Name    string `json:"name"`    // AllowName
	Minutes int    `json:"minutes"` // PauseBlocker
}

const recentNames = 15

// dialTunnel connects through the fastest tunnel, never past them.
func (a *App) dialTunnel(ctx context.Context, network, addr string) (net.Conn, error) {
	r := a.running()
	if r == nil {
		return nil, sinkhole.ErrNoUplink
	}
	var ups []uplink.Uplink
	for _, u := range r.ups.Snapshot() {
		if u.Healthy() {
			ups = append(ups, u)
		}
	}
	slices.SortStableFunc(ups, func(x, y uplink.Uplink) int { return int(x.RTT() - y.RTT()) })
	err := sinkhole.ErrNoUplink
	for _, u := range ups {
		try, cancel := context.WithTimeout(ctx, 10*time.Second)
		c, e := u.DialContext(try, network, addr)
		cancel()
		if e == nil {
			return c, nil
		}
		err = e
	}
	return nil, err
}

func (a *App) applyBlocker(c sinkhole.Config) {
	c.Host = true // the PC itself is the only client
	a.blocker.SetStats(c.Enabled, false)
	a.blocker.Configure(c)
}

// Blocker is the state of the ad blocker.
func (a *App) Blocker() BlockerStatus {
	c := a.config().Blocker
	r := a.blocker.Report(200, netip.Addr{})
	s := BlockerStatus{
		Enabled: c.Enabled, Connected: a.running() != nil, Lists: c.ListIDs(),
		Allow: append([]string{}, c.Allow...), Deny: append([]string{}, c.Deny...),
		Presets: sinkhole.Presets, State: a.blocker.Status(), Total: r.Total, Blocked: r.Blocked, Recent: []sinkhole.NameCount{},
	}
	// newest first, every name once
	for _, e := range r.Recent {
		if i := slices.IndexFunc(s.Recent, func(n sinkhole.NameCount) bool { return n.Name == e.Name }); i >= 0 {
			s.Recent[i].Count++
		} else if len(s.Recent) < recentNames {
			s.Recent = append(s.Recent, sinkhole.NameCount{Name: e.Name, Count: 1, Last: e.At, List: e.List})
		}
	}
	return s
}

func (a *App) editBlocker(f func(c *sinkhole.Config) error) error {
	a.op.Lock()
	defer a.op.Unlock()
	err := a.change(func(c *Config) error {
		b := c.Blocker
		if err := f(&b); err != nil {
			return err
		}
		if err := b.Normalize(); err != nil {
			return fmt.Errorf("Der Werbeblocker hat die Eingabe nicht angenommen: %w", err)
		}
		c.Blocker = b
		return nil
	})
	if err == nil {
		a.applyBlocker(a.config().Blocker)
		winsys.FlushDNS()
	}
	return err
}

// names reads pasted names and points at the line that is none.
func names(text string) ([]string, error) {
	for _, l := range strings.Split(text, "\n") {
		if _, err := sinkhole.ParseNames(l); err != nil {
			return nil, fmt.Errorf("Das ist kein Domainname: „%s“", strings.TrimSpace(l))
		}
	}
	out, err := sinkhole.ParseNames(text)
	if err != nil {
		return nil, errors.New("Das sind zu viele Namen. Bitte als Liste mit https-Adresse einbinden")
	}
	return out, nil
}

// SetBlocker changes the settings.
func (a *App) SetBlocker(q BlockerEdit) error {
	return a.editBlocker(func(c *sinkhole.Config) (err error) {
		if q.Enabled != nil {
			c.Enabled = *q.Enabled
		}
		if q.Lists != nil {
			for _, l := range *q.Lists {
				if !slices.ContainsFunc(sinkhole.Presets, func(p sinkhole.Preset) bool { return p.ID == l }) && !strings.HasPrefix(l, "https://") {
					return fmt.Errorf("Eigene Listen brauchen eine Adresse mit https://, nicht „%s“", l)
				}
			}
			c.Lists = append([]string{}, *q.Lists...)
		}
		if q.Allow != nil {
			if c.Allow, err = names(*q.Allow); err != nil {
				return err
			}
		}
		if q.Deny != nil {
			if c.Deny, err = names(*q.Deny); err != nil {
				return err
			}
		}
		return nil
	})
}

// AllowName adds an exception.
func (a *App) AllowName(name string) error {
	n, err := names(name)
	if err != nil {
		return err
	}
	if len(n) != 1 {
		return errors.New("Bitte genau einen Namen angeben")
	}
	return a.editBlocker(func(c *sinkhole.Config) error {
		c.Deny = slices.DeleteFunc(slices.Clone(c.Deny), func(s string) bool { return s == n[0] })
		c.Allow = append(slices.Clone(c.Allow), n[0])
		return nil
	})
}

// PauseBlocker suspends blocking (0 = go on).
func (a *App) PauseBlocker(d time.Duration) error {
	if d < 0 || d > 24*time.Hour {
		return errors.New("Höchstens 24 Stunden")
	}
	a.blocker.Pause(d)
	return nil
}

// RefreshBlocker fetches the lists now.
func (a *App) RefreshBlocker() error {
	if a.running() == nil {
		return errors.New("Bitte zuerst verbinden: Die Listen werden nur durch einen Tunnel geladen")
	}
	a.blocker.Refresh()
	return nil
}
