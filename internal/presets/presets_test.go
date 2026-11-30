package presets

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// Kept in sync with rules.ValidDomainPattern (rules imports config, which
// imports presets, so the check is repeated here instead of imported).
var label = regexp.MustCompile(`^[a-z0-9*_-]+$`)

func validPattern(p string) bool {
	q := strings.TrimPrefix(strings.TrimPrefix(p, "**."), "*.")
	ls := strings.Split(q, ".")
	if len(ls) < 2 || strings.Contains(ls[len(ls)-1], "*") {
		return false
	}
	for _, l := range ls {
		if l == "" || !label.MatchString(l) {
			return false
		}
	}
	return p == strings.ToLower(p) && !strings.ContainsAny(p, "/: ")
}

func TestTemplatesAreWellFormed(t *testing.T) {
	ids := map[string]bool{}
	for _, tpl := range All() {
		if tpl.ID == "" || tpl.NameDE == "" || tpl.NameEN == "" || tpl.DescDE == "" || tpl.DescEN == "" {
			t.Errorf("%q: id, names and descriptions are required", tpl.ID)
		}
		if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(tpl.ID) || ids[tpl.ID] {
			t.Errorf("%q: bad or duplicate id", tpl.ID)
		}
		ids[tpl.ID] = true
		if len(tpl.Domains) < 5 && len(tpl.Services) < 5 {
			t.Errorf("%q: only %d domains", tpl.ID, len(tpl.Domains))
		}
		seen := map[string]bool{}
		for _, d := range tpl.Domains {
			if !validPattern(d) {
				t.Errorf("%s: invalid pattern %q", tpl.ID, d)
			}
			if seen[d] {
				t.Errorf("%s: duplicate %q", tpl.ID, d)
			}
			seen[d] = true
		}
	}
	for _, want := range []string{"streaming-de", "streaming-us", "streaming-uk", "streaming-other", "music", "shopping", "banking", "banking-international", "crypto", "social", "gaming", "video-calls", "news", "news-international", "news-alternative", "mail-cloud", "ai"} {
		if _, ok := Get(want); !ok {
			t.Errorf("template %q missing", want)
		}
	}
}

func TestServicesNamedAndFlattened(t *testing.T) {
	for _, tpl := range All() {
		n := 0
		for _, sv := range tpl.Services {
			if sv.Name == "" || len(sv.Domains) == 0 {
				t.Errorf("%s: unnamed or empty service", tpl.ID)
			}
			n += len(sv.Domains)
		}
		if n != len(tpl.Domains) {
			t.Errorf("%s: Domains (%d) != sum of services (%d)", tpl.ID, len(tpl.Domains), n)
		}
	}
}

// IDs of earlier versions keep working through aliases: the old streaming
// template and every service it had.
func TestAliasesKeepOldIDs(t *testing.T) {
	if n := len(ServiceKeys("streaming")); n < 40 {
		t.Fatalf("template alias streaming -> %d services", n)
	}
	for _, id := range []string{"netflix", "disney-plus", "prime-video", "youtube", "apple-tv-plus", "dazn", "wow-sky", "joyn", "rtl-plus", "ard-zdf-arte", "twitch", "paramount-plus", "crunchyroll"} {
		if len(ExpandService("streaming/"+id)) == 0 {
			t.Errorf("streaming/%s no longer resolves", id)
		}
	}
	if got := ExpandService("streaming-us/netflix"); len(got) != 1 || got[0] != "streaming-us/netflix" {
		t.Fatalf("existing key: %v", got)
	}
	if len(ExpandService("nope/nope")) != 0 {
		t.Fatal("unknown key resolved")
	}
}

func TestAliasValidation(t *testing.T) {
	files := map[string]string{
		"templates/a.yaml": "id: a\nname: {de: A}\nservices: [{id: x, name: X, domains: ['**.x.example']}]\n",
	}
	for alias, ok := range map[string]bool{
		"old: [a]":       true,
		"old/x: [a/x]":   true,
		"a: [a]":         false, // shadows a template
		"a/x: [a/x]":     false, // shadows a service
		"old: [missing]": false,
		"old/x: [a/y]":   false,
		"old: []":        false,
	} {
		files["index.yaml"] = "version: t\ntemplates: [templates/a.yaml]\naliases: {" + alias + "}\n"
		_, err := load(func(n string) ([]byte, error) {
			b, ok := files[n]
			if !ok {
				return nil, fs.ErrNotExist
			}
			return []byte(b), nil
		})
		if (err == nil) != ok {
			t.Errorf("%s: err=%v", alias, err)
		}
	}
}
