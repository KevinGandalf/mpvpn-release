// Package rules matches domain patterns.
package rules

import (
	"path"
	"strings"
)

// MatchDomain implements DNS-style wildcards:
//
//	example.com      exactly example.com
//	*.example.com    apex or exactly one subdomain level
//	**.example.com   apex or any depth of subdomain
//	sparkasse-*.de   '*' inside a label matches within that label only
//	                 (sparkasse-hannover.de, not sparkasse-x.evil.de)
//
// The forms combine: **.sparkasse-*.de matches any depth below any
// Sparkasse domain.
func MatchDomain(pattern, domain string) bool {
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
