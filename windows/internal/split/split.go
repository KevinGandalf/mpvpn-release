// Package split decides which connections do not take part in the usual spread
// over the tunnels: they go past them ("Direkt") or through a certain one. It
// is what rules and Split DNS are in MPVPN, plus programs, which only a PC
// knows.
package split

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/KevinGandalf/mpvpn-win/internal/core/presets"
	"github.com/KevinGandalf/mpvpn-win/internal/core/rules"
)

// Rule is one entry of the list. It applies when any of its services, domains,
// addresses or programs fits.
type Rule struct {
	Name string `json:"name"`
	Off  bool   `json:"off,omitempty"`
	// Tunnel is the way out: the name of a tunnel, or "" for past all of them.
	Tunnel string `json:"tunnel"`
	// Services are templates ("banking") or parts of them
	// ("banking/sparkassen"); they follow the templates of the program.
	Services []string `json:"services"`
	Domains  []string `json:"domains"` // with all subdomains, or with wildcards
	IPs      []string `json:"ips"`
	Programs []string `json:"programs"` // chrome.exe, a full path, or a folder ending in \
}

const (
	maxRules   = 50
	maxEntries = 2000
)

// Normalize checks the rules and brings them into their stored form.
func Normalize(in []Rule) ([]Rule, error) {
	if len(in) > maxRules {
		return nil, fmt.Errorf("Mehr als %d Regeln gehen nicht", maxRules)
	}
	out := []Rule{}
	for _, r := range in {
		r.Name = strings.TrimSpace(r.Name)
		if r.Name == "" || len([]rune(r.Name)) > 40 {
			return nil, errors.New("Bitte der Regel einen Namen mit höchstens 40 Zeichen geben")
		}
		if slices.ContainsFunc(out, func(o Rule) bool { return strings.EqualFold(o.Name, r.Name) }) {
			return nil, fmt.Errorf("Eine Regel „%s“ gibt es schon", r.Name)
		}
		for _, s := range r.Services {
			if len(patterns(s)) == 0 {
				return nil, fmt.Errorf("Unbekannter Dienst „%s“", s)
			}
		}
		r.Services = tidy(r.Services, strings.TrimSpace)
		r.Domains = tidy(r.Domains, cleanDomain)
		for _, d := range r.Domains {
			if presets.ValidPattern(d) != nil {
				return nil, fmt.Errorf("Das ist kein Domainname: „%s“", d)
			}
		}
		r.IPs = tidy(r.IPs, strings.TrimSpace)
		for _, s := range r.IPs {
			if p, err := parseNet(s); err != nil {
				return nil, fmt.Errorf("Das ist keine IPv4-Adresse und kein Netz: „%s“", s)
			} else if p.Bits() == 0 {
				return nil, errors.New("0.0.0.0/0 wäre das ganze Internet. Dafür gibt es „Trennen“")
			}
		}
		r.Programs = tidy(r.Programs, func(s string) string { return strings.Trim(strings.TrimSpace(s), `"`) })
		for _, p := range r.Programs {
			if strings.Contains(p, "/") || !strings.HasSuffix(p, `\`) && !strings.HasSuffix(strings.ToLower(p), ".exe") {
				return nil, fmt.Errorf(`Programm „%s“: Bitte den Dateinamen (firefox.exe), den ganzen Pfad oder einen Ordner mit \ am Ende angeben`, p)
			}
		}
		n := len(r.Services) + len(r.Domains) + len(r.IPs) + len(r.Programs)
		if n == 0 {
			return nil, fmt.Errorf("Die Regel „%s“ ist leer. Bitte Dienste, Domains, Adressen oder Programme angeben", r.Name)
		}
		if n > maxEntries {
			return nil, fmt.Errorf("Mehr als %d Einträge je Regel gehen nicht", maxEntries)
		}
		out = append(out, r)
	}
	return out, nil
}

func tidy(in []string, f func(string) string) []string {
	out := []string{}
	for _, s := range in {
		if s = f(s); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// cleanDomain also takes the address of a page.
func cleanDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s, _, _ = strings.Cut(rest, "/")
	}
	return strings.TrimPrefix(strings.TrimSuffix(s, "."), "www.")
}

func parseNet(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, aerr := netip.ParseAddr(s)
		if aerr != nil {
			return p, aerr
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if !p.Addr().Is4() {
		return p, errors.New("not IPv4")
	}
	return p.Masked(), nil
}

// patterns are the domains behind an entry of Services.
func patterns(key string) (out []string) {
	keys := presets.ExpandService(key)
	if !strings.Contains(key, "/") {
		keys = presets.ServiceKeys(key)
	}
	for _, k := range keys {
		if s, ok := presets.LookupService(k); ok {
			out = append(out, s.Domains...)
		}
	}
	return out
}

// Decision is the way of one connection. Matched false: the usual spread.
type Decision struct {
	Matched bool
	Direct  bool
	Tunnel  string
}

type compiled struct {
	d        Decision
	domains  []string
	nets     []netip.Prefix
	programs []string // lower case
}

// Table holds the rules in force. A nil Table matches nothing.
type Table struct{ rules []compiled }

// Compile prepares normalized rules.
func Compile(in []Rule) *Table {
	t := &Table{}
	for _, r := range in {
		if r.Off {
			continue
		}
		c := compiled{d: Decision{Matched: true, Direct: r.Tunnel == "", Tunnel: r.Tunnel}}
		for _, s := range r.Services {
			c.domains = append(c.domains, patterns(s)...)
		}
		for _, d := range r.Domains {
			if !strings.HasPrefix(d, "*.") && !strings.HasPrefix(d, "**.") {
				d = "**." + d // people mean www.example.com, too
			}
			c.domains = append(c.domains, d)
		}
		for _, s := range r.IPs {
			if p, err := parseNet(s); err == nil {
				c.nets = append(c.nets, p)
			}
		}
		for _, p := range r.Programs {
			c.programs = append(c.programs, strings.ToLower(p))
		}
		t.rules = append(t.rules, c)
	}
	return t
}

// Name decides about a DNS lookup.
func (t *Table) Name(domain string) Decision { return t.Match(domain, netip.Addr{}, nil) }

// Match decides about a connection; the first rule that fits wins. program is
// asked only when a rule needs it.
func (t *Table) Match(domain string, dst netip.Addr, program func() string) Decision {
	if t == nil {
		return Decision{}
	}
	exe, asked := "", false
	for _, r := range t.rules {
		if domain != "" && slices.ContainsFunc(r.domains, func(p string) bool { return rules.MatchDomain(p, domain) }) {
			return r.d
		}
		if dst.IsValid() && slices.ContainsFunc(r.nets, func(p netip.Prefix) bool { return p.Contains(dst) }) {
			return r.d
		}
		if len(r.programs) > 0 && program != nil {
			if !asked {
				exe, asked = strings.ToLower(program()), true
			}
			if exe != "" && slices.ContainsFunc(r.programs, func(p string) bool { return isProgram(p, exe) }) {
				return r.d
			}
		}
	}
	return Decision{}
}

func isProgram(p, exe string) bool {
	switch {
	case strings.HasSuffix(p, `\`):
		return strings.HasPrefix(exe, p)
	case strings.Contains(p, `\`):
		return exe == p
	}
	return exe[strings.LastIndexByte(exe, '\\')+1:] == p
}
