package rules

import (
	"net/netip"
	"path"
	"strings"
	"sync/atomic"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/presets"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// Engine stores rules and supports atomic hot-reload.
type Engine struct {
	rules atomic.Pointer[[]config.RuleConfig]
	lists atomic.Pointer[resolved]
}

// resolved holds the lists as configured (raw, with template and service
// references) and as matched (patterns of the template set of generation gen).
type resolved struct {
	raw []config.ListConfig
	out []config.ListConfig
	gen int64
}

func resolve(raw []config.ListConfig) *resolved {
	g := presets.Generation()
	return &resolved{raw: raw, out: config.ResolveLists(raw), gen: g}
}

// currentLists re-resolves the lists when a new template set was installed
// (refresh from the central repository), so services pick up new domains.
func (e *Engine) currentLists() []config.ListConfig {
	r := e.lists.Load()
	if r == nil {
		return nil
	}
	if r.gen != presets.Generation() {
		n := resolve(r.raw)
		e.lists.CompareAndSwap(r, n)
		return n.out
	}
	return r.out
}

func New(rules []config.RuleConfig) *Engine {
	e := &Engine{}
	e.rules.Store(&rules)
	e.lists.Store(resolve(nil))
	return e
}

func (e *Engine) Reload(rules []config.RuleConfig) {
	e.rules.Store(&rules)
}

func (e *Engine) ReloadLists(lists []config.ListConfig) {
	e.lists.Store(resolve(lists))
}

func (e *Engine) ReloadAll(rules []config.RuleConfig, lists []config.ListConfig) {
	e.rules.Store(&rules)
	e.lists.Store(resolve(lists))
}

func (e *Engine) Match(f uplink.FlowKey) string {
	rules := e.rules.Load()
	if rules != nil {
		for _, r := range *rules {
			if matchRule(r.Match, f) {
				return r.Uplink
			}
		}
	}
	for _, l := range e.currentLists() {
		if up := matchList(l, f); up != "" {
			return up
		}
	}
	return ""
}

func (e *Engine) Count() int {
	n := 0
	if rules := e.rules.Load(); rules != nil {
		n += len(*rules)
	}
	if r := e.lists.Load(); r != nil {
		n += len(r.raw)
	}
	return n
}

func matchRule(m config.MatchConfig, f uplink.FlowKey) bool {
	// Port matching
	if m.DstPort != 0 && m.DstPort != f.DstPort {
		return false
	}

	// Protocol matching
	if m.Proto != 0 && m.Proto != f.Proto {
		return false
	}

	// Source (client) matching, e.g. a VLAN's network
	if m.SrcIP != "" {
		prefix, err := config.ParseDstIP(m.SrcIP)
		if err != nil || !f.Src.IsValid() || !prefix.Contains(f.Src.Unmap()) {
			return false
		}
	}

	// Destination IP matching (CIDR prefix)
	if m.DstIP != "" {
		prefix, err := config.ParseDstIP(m.DstIP)
		if err != nil {
			return false
		}
		if !prefix.Contains(f.Dst) {
			return false
		}
	}

	// Domain matching – a domain rule can only match when we know the domain
	if m.Domain != "" {
		if f.Domain == "" {
			return false
		}
		if !matchDomain(m.Domain, f.Domain) {
			return false
		}
	}

	// At least one non-empty match criterion must be specified
	if m.DstPort == 0 && m.Proto == 0 && m.DstIP == "" && m.Domain == "" && m.SrcIP == "" {
		return false
	}

	return true
}

// matchDomain implements DNS-style wildcards:
//
//	example.com      exactly example.com
//	*.example.com    apex or exactly one subdomain level
//	**.example.com   apex or any depth of subdomain
//	sparkasse-*.de   '*' inside a label matches within that label only
//	                 (sparkasse-hannover.de, not sparkasse-x.evil.de)
//
// The forms combine: **.sparkasse-*.de matches any depth below any
// Sparkasse domain.
func matchDomain(pattern, domain string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if pattern == "" || domain == "" {
		return false
	}
	switch {
	case strings.HasPrefix(pattern, "**."):
		base := pattern[3:]
		if labelsMatch(base, domain) {
			return true
		}
		dl := strings.Split(domain, ".")
		n := len(strings.Split(base, "."))
		for i := 1; i+n <= len(dl); i++ {
			if labelsMatch(base, strings.Join(dl[i:], ".")) {
				return true
			}
		}
		return false
	case strings.HasPrefix(pattern, "*."):
		base := pattern[2:]
		if labelsMatch(base, domain) {
			return true
		}
		_, rest, ok := strings.Cut(domain, ".")
		return ok && labelsMatch(base, rest)
	default:
		return labelsMatch(pattern, domain)
	}
}

// labelsMatch compares two names label by label; a '*' in a pattern label
// matches any characters within that one label.
func labelsMatch(pattern, domain string) bool {
	if !strings.Contains(pattern, "*") {
		return pattern == domain
	}
	pl := strings.Split(pattern, ".")
	dl := strings.Split(domain, ".")
	if len(pl) != len(dl) {
		return false
	}
	for i := range pl {
		if ok, err := path.Match(pl[i], dl[i]); err != nil || !ok {
			return false
		}
	}
	return true
}

// ValidDomainPattern reports why p is not a usable domain pattern (nil if
// it is). See config.ValidDomainPattern.
func ValidDomainPattern(p string) error { return config.ValidDomainPattern(p) }

// matchList returns the uplink for f if the list matches ("" if not): an
// override whose pattern matches the domain wins over the list's uplink.
func matchList(l config.ListConfig, f uplink.FlowKey) string {
	if f.Domain != "" {
		// The most specific matching override wins (longest pattern,
		// ties by name): map order must not decide.
		best, bestUp := "", ""
		for p, up := range l.Overrides {
			if matchDomain(p, f.Domain) && (len(p) > len(best) || len(p) == len(best) && p < best) {
				best, bestUp = p, up
			}
		}
		if bestUp != "" {
			return bestUp
		}
		for _, d := range l.Domains {
			if matchDomain(strings.TrimSpace(d), f.Domain) {
				return l.Uplink
			}
		}
	}
	if f.Dst.IsValid() {
		for _, raw := range l.IPs {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if pfx, err := netip.ParsePrefix(raw); err == nil {
				if pfx.Contains(f.Dst) {
					return l.Uplink
				}
				continue
			}
			if ip, err := netip.ParseAddr(raw); err == nil && ip == f.Dst {
				return l.Uplink
			}
		}
	}
	return ""
}
