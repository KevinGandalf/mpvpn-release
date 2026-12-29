package sinkhole

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestPastedLists(t *testing.T) {
	c := Config{Custom: []Custom{{Name: "a", Names: []string{"127.0.0.1 localhost\n::1 ip6-localhost\n0.0.0.0 ads.example\n.dot.example\n||x.example^\n||y.example^$third-party\n@@||z.example^\nshop.example##.banner"}}}}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	if n := c.Custom[0].Names; len(n) != 3 || n[0] != "ads.example" || n[1] != "dot.example" || n[2] != "x.example" {
		t.Fatal(n)
	}
	if _, err := ParseNames("@@||z.example^"); err == nil {
		t.Fatal("rule accepted as an own name")
	}
}

func TestListURLWithComma(t *testing.T) {
	l, err := NormLists([]string{"https://lists.example/a,b.txt"})
	if err != nil || l[0] != "https://lists.example/a%2Cb.txt" {
		t.Fatal(l, err)
	}
}

// "lists: []" must survive writing the configuration (vault).
func TestYAMLKeepsEmptyLists(t *testing.T) {
	in := Config{Enabled: true, Lists: []string{}, Targets: []Target{{Target: "vlan:3", Enabled: true, Lists: []string{}}, {Target: "vlan:4", Enabled: true}}, Interval: 2 * time.Hour}
	b, err := yaml.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Config
	if err := yaml.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Lists == nil || out.Targets[0].Lists == nil || out.Targets[1].Lists != nil || out.Interval != in.Interval {
		t.Fatalf("%s%+v", b, out)
	}
	if b, _ := yaml.Marshal(Config{Enabled: true}); string(b) != "enabled: true\n" {
		t.Fatalf("%s", b)
	}
}

func TestRetryWithoutUplink(t *testing.T) {
	dir := t.TempDir()
	left := filepath.Join(dir, DefaultList+".tmp-1")
	if err := os.WriteFile(left, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e := New(dir, func(context.Context, string, string) (net.Conn, error) { return nil, ErrNoUplink })
	e.Configure(Config{Enabled: true})
	e.loadCached()
	if _, err := os.Stat(left); err == nil {
		t.Fatal("temporary file of a crash kept")
	}
	if d := e.fetchDue(t.Context()); d > retryUplink {
		t.Fatal("next try in", d)
	}
	// a list fetched while the clock was ahead is due
	e.lists[DefaultList] = &listState{meta: meta{FetchedAt: time.Now().Add(1000 * time.Hour)}}
	e.fetchDue(t.Context())
	if e.lists[DefaultList].err == "" {
		t.Fatal("not tried")
	}
}
