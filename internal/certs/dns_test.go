package certs

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// The DNS providers against fake APIs: the requests they send.
func TestDNSProviders(t *testing.T) {
	var mu sync.Mutex
	var log []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		log = append(log, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization")+" "+string(b))
		mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/cf/zones") && r.Method == "GET":
			if r.URL.Query().Get("name") == "example.org" {
				_, _ = io.WriteString(w, `{"result":[{"id":"z1"}]}`)
			} else {
				_, _ = io.WriteString(w, `{"result":[]}`)
			}
		case strings.HasPrefix(r.URL.Path, "/cf/") && r.Method == "POST":
			_, _ = io.WriteString(w, `{"result":{"id":"r9"}}`)
		case r.URL.Path == "/hz/zones":
			if r.URL.Query().Get("name") == "example.org" {
				_, _ = io.WriteString(w, `{"zones":[{"id":1,"name":"example.org"}]}`)
			} else {
				_, _ = io.WriteString(w, `{"zones":[]}`)
			}
		case r.URL.Path == "/desec/domains/":
			_ = json.NewEncoder(w).Encode([]map[string]string{{"name": "example.org"}})
		case r.URL.Path == "/duck/update":
			_, _ = io.WriteString(w, "OK")
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	fq := "_acme-challenge.home.example.org"
	for _, tc := range []struct {
		o    DNSOptions
		want []string
	}{
		{DNSOptions{Provider: "cloudflare", Token: "T", APIBase: srv.URL + "/cf"}, []string{
			"GET /cf/zones?name=_acme-challenge.home.example.org Bearer T",
			"GET /cf/zones?name=home.example.org Bearer T",
			"GET /cf/zones?name=example.org Bearer T",
			`POST /cf/zones/z1/dns_records Bearer T {"content":"VAL","name":"_acme-challenge.home.example.org","ttl":60,"type":"TXT"}`,
			"DELETE /cf/zones/z1/dns_records/r9 Bearer T"}},
		{DNSOptions{Provider: "hetzner", Token: "T", APIBase: srv.URL + "/hz"}, []string{
			"GET /hz/zones?name=_acme-challenge.home.example.org Bearer T",
			"GET /hz/zones?name=home.example.org Bearer T",
			"GET /hz/zones?name=example.org Bearer T",
			`POST /hz/zones/example.org/rrsets/_acme-challenge.home/TXT/actions/add_records Bearer T {"records":[{"value":"\"VAL\""}],"ttl":60}`,
			"GET /hz/zones?name=_acme-challenge.home.example.org Bearer T",
			"GET /hz/zones?name=home.example.org Bearer T",
			"GET /hz/zones?name=example.org Bearer T",
			`POST /hz/zones/example.org/rrsets/_acme-challenge.home/TXT/actions/remove_records Bearer T {"records":[{"value":"\"VAL\""}]}`}},
		{DNSOptions{Provider: "desec", Token: "T", APIBase: srv.URL + "/desec"}, []string{
			"GET /desec/domains/?owns_qname=_acme-challenge.home.example.org Token T",
			`PUT /desec/domains/example.org/rrsets/ Token T [{"records":["\"VAL\""],"subname":"_acme-challenge.home","ttl":3600,"type":"TXT"}]`,
			"GET /desec/domains/?owns_qname=_acme-challenge.home.example.org Token T",
			`PUT /desec/domains/example.org/rrsets/ Token T [{"records":[],"subname":"_acme-challenge.home","ttl":3600,"type":"TXT"}]`}},
		{DNSOptions{Provider: "duckdns", Token: "T", APIBase: srv.URL + "/duck"}, []string{
			"GET /duck/update?domains=home&token=T&txt=VAL",
			"GET /duck/update?clear=true&domains=home&token=T&txt="}},
	} {
		mu.Lock()
		log = nil
		mu.Unlock()
		fqdn := fq
		if tc.o.Provider == "duckdns" {
			fqdn = "_acme-challenge.home.duckdns.org"
		}
		p, err := NewDNSProvider(tc.o, srv.Client())
		if err != nil {
			t.Fatal(err)
		}
		if err := p.present(ctx, fqdn, []string{"VAL"}); err != nil {
			t.Fatalf("%s present: %v", tc.o.Provider, err)
		}
		if err := p.cleanup(ctx, fqdn, []string{"VAL"}); err != nil {
			t.Fatalf("%s cleanup: %v", tc.o.Provider, err)
		}
		mu.Lock()
		got := log
		mu.Unlock()
		if len(got) < len(tc.want) {
			t.Fatalf("%s: %q", tc.o.Provider, got)
		}
		for i, w := range tc.want {
			if !strings.HasPrefix(strings.TrimSpace(got[i]), w) {
				t.Fatalf("%s request %d:\n got %q\nwant %q", tc.o.Provider, i, got[i], w)
			}
		}
	}
	for _, bad := range []DNSOptions{{Provider: "cloudflare"}, {Provider: "hook"}, {Provider: "route53", Token: "x"}} {
		if _, err := NewDNSProvider(bad, nil); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
}
