// Package presets holds the Split DNS templates: domain sets for common
// services, grouped into templates (streaming, banking, …) and services
// (Netflix, Sparkassen, …).
//
// The templates are maintained centrally in the git repository
// github.com/KevinGandalf/mpvpn-lists (index.yaml + templates/*.yaml). A copy
// of that repository is built into the binary (builtin/), so MPVPN works
// offline and on first boot; at runtime the current version is fetched from
// the repository (see remote.go), checked, cached and swapped in.
//
// Lists refer to services by key ("streaming/netflix"), not by copying
// domains: when the repository adds a domain to a service, every list that
// contains the service uses it after the next refresh.
//
// Patterns use MPVPN's DNS wildcards:
//
//	example.com        exactly this name
//	*.example.com      the name and subdomains one level deep
//	**.example.com     the name and subdomains at any depth
//	sparkasse-*.de     '*' inside one label (here: any Sparkasse domain)
package presets

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

// Service is one service inside a template (e.g. Netflix in streaming).
type Service struct {
	ID      string   `json:"id" yaml:"id"`
	Name    string   `json:"name" yaml:"name"`
	Domains []string `json:"domains" yaml:"domains"`
}

// Template is one preset.
type Template struct {
	ID       string    `json:"id"`
	NameDE   string    `json:"name_de"`
	NameEN   string    `json:"name_en"`
	DescDE   string    `json:"desc_de"`
	DescEN   string    `json:"desc_en"`
	Priority int       `json:"priority"`
	Services []Service `json:"services"`
	// Domains is every pattern of all services.
	Domains []string `json:"domains"`
}

// Key identifies a service across templates: "<template>/<service>".
func Key(templateID, serviceID string) string { return templateID + "/" + serviceID }

// Set is one loaded version of the templates.
type Set struct {
	Version   string     `json:"version"`
	Source    string     `json:"source"` // "builtin", "cache" or the repository URL
	FetchedAt string     `json:"fetched_at,omitempty"`
	Templates []Template `json:"templates"`
	// Aliases keep old IDs working after a template or service was renamed
	// or split: "streaming" -> [streaming-de, streaming-us, …],
	// "streaming/netflix" -> [streaming-us/netflix].
	Aliases  map[string][]string `json:"aliases,omitempty"`
	services map[string]Service
}

// Limits for a template set; a repository that breaks them is rejected.
const (
	maxTemplates = 100
	maxServices  = 2000
	maxPatterns  = 20000
	maxFileBytes = 512 << 10
)

var (
	//go:embed builtin
	builtinFS embed.FS

	current atomic.Pointer[Set]
	gen     atomic.Int64 // bumped on every swap; consumers re-resolve lists
)

func init() {
	s, err := loadFS(builtinFS, "builtin")
	if err != nil {
		panic("presets: built-in templates invalid: " + err.Error())
	}
	s.Source = "builtin"
	install(s)
}

func install(s *Set) {
	s.index()
	current.Store(s)
	gen.Add(1)
}

func (s *Set) index() {
	s.services = map[string]Service{}
	for i := range s.Templates {
		t := &s.Templates[i]
		t.Domains = nil
		for _, sv := range t.Services {
			t.Domains = append(t.Domains, sv.Domains...)
			s.services[Key(t.ID, sv.ID)] = sv
		}
	}
	sort.Slice(s.Templates, func(i, j int) bool { return s.Templates[i].ID < s.Templates[j].ID })
}

// Current returns the template set in use.
func Current() *Set { return current.Load() }

// Generation changes whenever a new template set is installed.
func Generation() int64 { return gen.Load() }

// All returns the templates sorted by ID.
func All() []Template { return Current().Templates }

// Get returns the template with this ID.
func Get(id string) (Template, bool) {
	for _, t := range Current().Templates {
		if t.ID == id {
			return t, true
		}
	}
	return Template{}, false
}

// IDs lists the template IDs.
func IDs() []string {
	var ids []string
	for _, t := range Current().Templates {
		ids = append(ids, t.ID)
	}
	return ids
}

// LookupService returns a service by key ("streaming/netflix").
func LookupService(key string) (Service, bool) {
	sv, ok := Current().services[key]
	return sv, ok
}

// ServiceKeys returns the keys of all services of a template (or of the
// templates an alias stands for).
func ServiceKeys(templateID string) []string {
	cur := Current()
	ids := []string{templateID}
	if _, ok := Get(templateID); !ok {
		ids = cur.Aliases[templateID]
	}
	var keys []string
	for _, id := range ids {
		t, ok := Get(id)
		if !ok {
			continue
		}
		for _, sv := range t.Services {
			keys = append(keys, Key(t.ID, sv.ID))
		}
	}
	return keys
}

// ExpandService returns the current keys for a service key: the key itself,
// the services an alias points to, or nothing if it is unknown.
func ExpandService(key string) []string {
	cur := Current()
	if _, ok := cur.services[key]; ok {
		return []string{key}
	}
	var out []string
	for _, k := range cur.Aliases[key] {
		if _, ok := cur.services[k]; ok {
			out = append(out, k)
		}
	}
	return out
}

// --- file format (same in builtin/ and in the repository) ---

type indexFile struct {
	Version   string              `yaml:"version"`
	Templates []string            `yaml:"templates"`
	Aliases   map[string][]string `yaml:"aliases"`
}

type templateFile struct {
	ID          string            `yaml:"id"`
	Name        map[string]string `yaml:"name"`
	Description map[string]string `yaml:"description"`
	Priority    int               `yaml:"priority"`
	Services    []Service         `yaml:"services"`
}

// loadFS reads index.yaml and the template files it names from fsys/dir.
func loadFS(fsys fs.FS, dir string) (*Set, error) {
	return load(func(name string) ([]byte, error) { return fs.ReadFile(fsys, path.Join(dir, name)) })
}

// load parses and checks a template set; read returns a file of the set by
// its path relative to the set's root.
func load(read func(name string) ([]byte, error)) (*Set, error) {
	b, err := read("index.yaml")
	if err != nil {
		return nil, fmt.Errorf("index.yaml: %w", err)
	}
	var idx indexFile
	if err := yaml.Unmarshal(b, &idx); err != nil {
		return nil, fmt.Errorf("index.yaml: %w", err)
	}
	if len(idx.Templates) == 0 || len(idx.Templates) > maxTemplates {
		return nil, fmt.Errorf("index.yaml: %d templates (1..%d)", len(idx.Templates), maxTemplates)
	}
	set := &Set{Version: strings.TrimSpace(idx.Version)}
	seen := map[string]bool{}
	services, patterns := 0, 0
	for _, f := range idx.Templates {
		if !validFile.MatchString(f) {
			return nil, fmt.Errorf("index.yaml: bad template path %q (want templates/<id>.yaml)", f)
		}
		b, err := read(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if len(b) > maxFileBytes {
			return nil, fmt.Errorf("%s: larger than %d bytes", f, maxFileBytes)
		}
		var tf templateFile
		if err := yaml.Unmarshal(b, &tf); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		t, err := tf.check(f)
		if err != nil {
			return nil, err
		}
		if seen[t.ID] {
			return nil, fmt.Errorf("%s: duplicate template id %q", f, t.ID)
		}
		seen[t.ID] = true
		services += len(t.Services)
		for _, sv := range t.Services {
			patterns += len(sv.Domains)
		}
		set.Templates = append(set.Templates, t)
	}
	if services > maxServices || patterns > maxPatterns {
		return nil, fmt.Errorf("too large: %d services, %d patterns (max %d / %d)", services, patterns, maxServices, maxPatterns)
	}
	set.index()
	if err := set.checkAliases(idx.Aliases); err != nil {
		return nil, err
	}
	return set, nil
}

// checkAliases accepts "<old template>": [templates] and
// "<old template>/<old service>": [service keys]; every target must exist and
// an alias must not shadow a template or service that exists.
func (s *Set) checkAliases(in map[string][]string) error {
	if len(in) > maxServices {
		return fmt.Errorf("index.yaml: too many aliases")
	}
	tpl := map[string]bool{}
	for _, t := range s.Templates {
		tpl[t.ID] = true
	}
	s.Aliases = map[string][]string{}
	for from, to := range in {
		svc := strings.Contains(from, "/")
		if svc {
			a, b, _ := strings.Cut(from, "/")
			if !validID.MatchString(a) || !validID.MatchString(b) {
				return fmt.Errorf("index.yaml: alias %q: bad key", from)
			}
			if _, ok := s.services[from]; ok {
				return fmt.Errorf("index.yaml: alias %q shadows an existing service", from)
			}
		} else {
			if !validID.MatchString(from) {
				return fmt.Errorf("index.yaml: alias %q: bad id", from)
			}
			if tpl[from] {
				return fmt.Errorf("index.yaml: alias %q shadows an existing template", from)
			}
		}
		if len(to) == 0 {
			return fmt.Errorf("index.yaml: alias %q has no target", from)
		}
		for _, t := range to {
			if svc {
				if _, ok := s.services[t]; !ok {
					return fmt.Errorf("index.yaml: alias %q: unknown service %q", from, t)
				}
			} else if !tpl[t] {
				return fmt.Errorf("index.yaml: alias %q: unknown template %q", from, t)
			}
		}
		s.Aliases[from] = append([]string(nil), to...)
	}
	return nil
}

var (
	validID   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
	validFile = regexp.MustCompile(`^templates/[a-z0-9][a-z0-9-]{0,40}\.yaml$`)
	labelRe   = regexp.MustCompile(`^[a-z0-9*_-]+$`)
)

func (tf templateFile) check(file string) (Template, error) {
	t := Template{ID: tf.ID, NameDE: tf.Name["de"], NameEN: tf.Name["en"], DescDE: tf.Description["de"], DescEN: tf.Description["en"], Priority: tf.Priority}
	if !validID.MatchString(t.ID) || "templates/"+t.ID+".yaml" != file {
		return t, fmt.Errorf("%s: id %q must be lower-case a-z0-9- and match the file name", file, t.ID)
	}
	if t.NameEN == "" {
		t.NameEN = t.NameDE
	}
	if t.NameDE == "" {
		t.NameDE = t.NameEN
	}
	if t.NameDE == "" {
		return t, fmt.Errorf("%s: name missing", file)
	}
	if t.DescEN == "" {
		t.DescEN = t.DescDE
	}
	if t.DescDE == "" {
		t.DescDE = t.DescEN
	}
	if t.Priority < -100 || t.Priority > 100 {
		return t, fmt.Errorf("%s: priority %d out of -100..100", file, t.Priority)
	}
	if len(tf.Services) == 0 {
		return t, fmt.Errorf("%s: no services", file)
	}
	ids := map[string]bool{}
	for _, sv := range tf.Services {
		sv.Name = strings.TrimSpace(sv.Name)
		if !validID.MatchString(sv.ID) || ids[sv.ID] {
			return t, fmt.Errorf("%s: service id %q invalid or duplicate", file, sv.ID)
		}
		ids[sv.ID] = true
		if sv.Name == "" || len(sv.Name) > 80 {
			return t, fmt.Errorf("%s: service %s: name missing or too long", file, sv.ID)
		}
		if len(sv.Domains) == 0 {
			return t, fmt.Errorf("%s: service %s: no domains", file, sv.ID)
		}
		dom := map[string]bool{}
		for i, d := range sv.Domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if err := ValidPattern(d); err != nil {
				return t, fmt.Errorf("%s: service %s: %w", file, sv.ID, err)
			}
			if dom[d] {
				return t, fmt.Errorf("%s: service %s: duplicate %q", file, sv.ID, d)
			}
			dom[d] = true
			sv.Domains[i] = d
		}
		t.Services = append(t.Services, sv)
	}
	return t, nil
}

// ValidPattern reports why p is not a usable domain pattern (nil if it is).
// It catches pasted URLs, ports and spaces, which never match.
func ValidPattern(p string) error {
	q := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p), "."))
	if q == "" {
		return fmt.Errorf("empty domain")
	}
	if strings.ContainsAny(q, "/: ") {
		return fmt.Errorf("%q: domain only, no URL, port or spaces (e.g. **.netflix.com)", p)
	}
	q = strings.TrimPrefix(strings.TrimPrefix(q, "**."), "*.")
	labels := strings.Split(q, ".")
	if len(labels) < 2 {
		return fmt.Errorf("%q: needs at least a name and a top-level domain", p)
	}
	for _, l := range labels {
		if l == "" || !labelRe.MatchString(l) || l == "*" && len(labels) == 2 {
			return fmt.Errorf("%q: invalid label %q", p, l)
		}
	}
	if strings.Contains(labels[len(labels)-1], "*") {
		return fmt.Errorf("%q: no wildcard in the top-level domain", p)
	}
	return nil
}
