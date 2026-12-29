// Package sinkhole is MPVPN's DNS blocker: names of ads, trackers and malware
// that are on a block list are answered with 0.0.0.0 instead of being looked
// up. It loads the lists (through the tunnels, cached on disk) and decides
// per name; internal/dns gives the answers. docs/dns-sinkhole.md.
package sinkhole

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
)

// Preset is a block list MPVPN offers for selection.
type Preset struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
	// About is the approximate number of names (shown before the download).
	About int `json:"about"`
}

const hagezi = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"

// Presets are the lists offered in the admin UI (HaGeZi's DNS Blocklists,
// GPL-3.0). They are downloaded by the box, not shipped with MPVPN.
var Presets = []Preset{
	{"hagezi-light", "HaGeZi Light", hagezi + "light-onlydomains.txt", 101000},
	{"hagezi-normal", "HaGeZi Normal", hagezi + "multi-onlydomains.txt", 197000},
	{"hagezi-pro", "HaGeZi Pro", hagezi + "pro-onlydomains.txt", 242000},
	{"hagezi-proplus", "HaGeZi Pro++", hagezi + "pro.plus-onlydomains.txt", 282000},
	{"hagezi-threats", "HaGeZi Threat Intelligence (Medium)", hagezi + "tif.medium-onlydomains.txt", 258000},
	{"hagezi-doh", "HaGeZi DoH", hagezi + "doh-onlydomains.txt", 3600},
}

// DefaultList is used when the blocker is on and no list was chosen.
const DefaultList = "hagezi-normal"

const maxOwnNames = 50000

// ParseNames reads own names, one per line or separated by spaces or commas,
// in any format the lists have (a pasted hosts or AdBlock list works). A name
// always includes its subdomains.
func ParseNames(text string) ([]string, error) { return parseNames(text, false) }

// parseNames with list set reads a pasted list: AdBlock rules that only a
// browser can apply are skipped, as in a downloaded list.
func parseNames(text string, list bool) ([]string, error) {
	out, seen := []string{}, map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = stripComment(line)
		if line == "" {
			continue
		}
		var names []string
		if n, _, ok := parseLine(line); ok {
			names = n
		} else if f := strings.Fields(line); isAddr(f[0]) && len(f) > 1 {
			continue // "127.0.0.1 localhost" at the top of every hosts file
		} else if list && browserRule(line) {
			continue
		} else {
			for _, f := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' }) {
				n, ok := cleanName(f)
				if !ok {
					return nil, fmt.Errorf("not a domain name: %q", f)
				}
				names = append(names, n)
			}
		}
		for _, n := range names {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
		if len(out) > maxOwnNames {
			return nil, fmt.Errorf("at most %d names – put longer lists behind an https:// URL", maxOwnNames)
		}
	}
	return out, nil
}

func isAddr(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

func browserRule(line string) bool {
	return strings.HasPrefix(line, "||") || strings.HasPrefix(line, "@@") || strings.HasPrefix(line, "/") ||
		strings.Contains(line, "##") || strings.Contains(line, "#@#") || strings.Contains(line, "#?#")
}

func stripComment(line string) string {
	line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' {
		return ""
	}
	if i := strings.Index(line, " #"); i >= 0 {
		line = line[:i]
	} else if i := strings.Index(line, "\t#"); i >= 0 {
		line = line[:i]
	}
	return strings.TrimSpace(line)
}

// parseLine reads one line of a list without comments: a plain name, "*.name",
// AdBlock "||name^" (each with subdomains) or a hosts line "0.0.0.0 name …"
// (exact = only that name).
func parseLine(line string) (names []string, exact, ok bool) {
	if rest, found := strings.CutPrefix(line, "||"); found {
		rest, opts, _ := strings.Cut(rest, "^")
		if opts != "" && opts != "$all" && opts != "$important" {
			return nil, false, false // applies only in a browser
		}
		n, ok := cleanName(rest)
		return []string{n}, false, ok
	}
	f := strings.Fields(line)
	if len(f) == 1 {
		n, ok := cleanName(f[0])
		return []string{n}, false, ok
	}
	if !isAddr(f[0]) {
		return nil, false, false
	}
	for _, x := range f[1:] {
		if n, ok := cleanName(x); ok && strings.Contains(n, ".") {
			names = append(names, n)
		}
	}
	return names, true, len(names) > 0
}

// cleanName normalises a domain name: lower case, punycode, no "*." or dot in
// front and no final dot. Addresses are not names.
func cleanName(s string) (string, bool) {
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "*"), "."), ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			a, err := idna.Lookup.ToASCII(s)
			if err != nil {
				return "", false
			}
			s = a
			break
		}
	}
	label := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '.':
			if label == 0 {
				return "", false
			}
			label = 0
			continue
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return "", false
		}
		if label++; label > 63 {
			return "", false
		}
	}
	if last := s[strings.LastIndexByte(s, '.')+1:]; last == "" || strings.Trim(last, "0123456789") == "" {
		return "", false
	}
	return s, true
}

// readList calls add for every name of a downloaded list. It fails when the
// text is no block list (an HTML error page, an empty file). Names without a
// dot are skipped: a list must not switch off a whole top-level domain.
func readList(r io.Reader, add func(name string, exact bool) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 16<<10), 64<<10)
	good, bad := 0, 0
	for sc.Scan() {
		line := stripComment(sc.Text())
		if line == "" {
			continue
		}
		names, exact, ok := parseLine(line)
		if !ok {
			bad++
			continue
		}
		for _, n := range names {
			if !strings.Contains(n, ".") {
				continue
			}
			good++
			if err := add(n, exact); err != nil {
				return err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if good == 0 || bad > good {
		return errors.New("not a block list (one domain per line, hosts or AdBlock format)")
	}
	return nil
}
