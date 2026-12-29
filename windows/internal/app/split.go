package app

import (
	"github.com/KevinGandalf/mpvpn-win/internal/core/presets"
	"github.com/KevinGandalf/mpvpn-win/internal/split"
	"github.com/KevinGandalf/mpvpn-win/internal/winsys"
)

// SplitStatus is the page's section for split tunneling.
type SplitStatus struct {
	Rules     []split.Rule `json:"rules"`
	Tunnels   []string     `json:"tunnels"`
	Templates []Template   `json:"templates"`
}

// Template is a group of services to choose from.
type Template struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Services []Service `json:"services"`
}

// Service is one of them; its key is what a rule stores.
type Service struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// Split returns the rules and what a new one can be made of.
func (a *App) Split() SplitStatus {
	c := a.config()
	s := SplitStatus{Rules: append([]split.Rule{}, c.Split...), Tunnels: []string{}}
	for _, t := range c.Tunnels {
		s.Tunnels = append(s.Tunnels, t.Name)
	}
	for _, t := range presets.All() {
		x := Template{ID: t.ID, Name: t.NameDE}
		for _, v := range t.Services {
			x.Services = append(x.Services, Service{presets.Key(t.ID, v.ID), v.Name})
		}
		s.Templates = append(s.Templates, x)
	}
	return s
}

// SetSplit replaces the rules. They apply to new connections.
func (a *App) SetSplit(rs []split.Rule) error {
	a.op.Lock()
	defer a.op.Unlock()
	rs, err := split.Normalize(rs)
	if err != nil {
		return err
	}
	if err := a.change(func(c *Config) error { c.Split = rs; return nil }); err != nil {
		return err
	}
	if r := a.running(); r != nil {
		r.eng.Split.Store(split.Compile(rs))
	}
	winsys.FlushDNS()
	return nil
}
