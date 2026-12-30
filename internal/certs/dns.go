// Package certs issues and renews certificates of Let's Encrypt (ACME) and
// hands them to the services of the box: admin UI, HTTP/3 access,
// obfuscation relay (docs/zertifikate.md).
package certs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// DNSOptions for the DNS-01 challenge: the TXT record _acme-challenge.<domain>
// is set through a provider's API or a script. Needs no open port at all.
type DNSOptions struct {
	// Provider: cloudflare (API token with Zone.DNS edit), hetzner (API token
	// of the Console project, read & write), desec (token),
	// duckdns (account token, domain *.duckdns.org) or hook (script).
	Provider string
	Token    string
	// Hook is a script called as: hook present|cleanup <fqdn> <value>.
	Hook string
	// Wait for the record to show up in DNS (default 2 min; the challenge
	// is answered after at most this time even if the check fails).
	Wait time.Duration
	// API base URL override (tests).
	APIBase string
}

type DNSProvider interface {
	// present publishes all values at fqdn (a name and its wildcard share
	// one record name).
	present(ctx context.Context, fqdn string, values []string) error
	cleanup(ctx context.Context, fqdn string, values []string) error
}

func NewDNSProvider(o DNSOptions, hc *http.Client) (DNSProvider, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	switch strings.ToLower(o.Provider) {
	case "cloudflare":
		if o.Token == "" {
			return nil, errors.New("dns-01 cloudflare: API token missing")
		}
		return &cloudflare{token: o.Token, base: def(o.APIBase, "https://api.cloudflare.com/client/v4"), hc: hc}, nil
	case "hetzner":
		if o.Token == "" {
			return nil, errors.New("dns-01 hetzner: API token missing")
		}
		return &hetzner{token: o.Token, base: def(o.APIBase, "https://api.hetzner.cloud/v1"), hc: hc}, nil
	case "desec":
		if o.Token == "" {
			return nil, errors.New("dns-01 desec: token missing")
		}
		return &desec{token: o.Token, base: def(o.APIBase, "https://desec.io/api/v1"), hc: hc}, nil
	case "duckdns":
		if o.Token == "" {
			return nil, errors.New("dns-01 duckdns: token missing")
		}
		return &duckdns{token: o.Token, base: def(o.APIBase, "https://www.duckdns.org"), hc: hc}, nil
	case "hook":
		if o.Hook == "" {
			return nil, errors.New("dns-01 hook: script missing")
		}
		return hook(o.Hook), nil
	default:
		return nil, fmt.Errorf("dns-01: unknown provider %q (cloudflare, hetzner, desec, duckdns, hook)", o.Provider)
	}
}

func def(v, d string) string {
	if v != "" {
		return strings.TrimRight(v, "/")
	}
	return d
}

func apiJSON(ctx context.Context, hc *http.Client, method, u string, hdr map[string]string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: HTTP %d: %s", method, u, resp.StatusCode, strings.TrimSpace(string(b[:min(len(b), 300)])))
	}
	if out != nil && len(b) > 0 {
		return json.Unmarshal(b, out)
	}
	return nil
}

// candidates: a.b.example.org → a.b.example.org, b.example.org, example.org
func zoneCandidates(fqdn string) []string {
	parts := strings.Split(strings.TrimSuffix(fqdn, "."), ".")
	var out []string
	for i := 0; i < len(parts)-1; i++ {
		out = append(out, strings.Join(parts[i:], "."))
	}
	return out
}

// Cloudflare: https://developers.cloudflare.com/api/resources/dns/subresources/records/
type cloudflare struct {
	token, base string
	hc          *http.Client
	mu          sync.Mutex
	ids         map[string]string // value → record id
}

func (c *cloudflare) hdr() map[string]string {
	return map[string]string{"Authorization": "Bearer " + c.token}
}

func (c *cloudflare) zone(ctx context.Context, fqdn string) (string, error) {
	for _, z := range zoneCandidates(fqdn) {
		var r struct {
			Result []struct{ ID string } `json:"result"`
		}
		if err := apiJSON(ctx, c.hc, "GET", c.base+"/zones?name="+url.QueryEscape(z), c.hdr(), nil, &r); err != nil {
			return "", err
		}
		if len(r.Result) > 0 {
			return r.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("cloudflare: no zone for %s", fqdn)
}

func (c *cloudflare) present(ctx context.Context, fqdn string, values []string) error {
	z, err := c.zone(ctx, fqdn)
	if err != nil {
		return err
	}
	for _, v := range values {
		if err := c.add(ctx, z, fqdn, v); err != nil {
			return err
		}
	}
	return nil
}

func (c *cloudflare) add(ctx context.Context, z, fqdn, value string) error {
	var r struct {
		Result struct{ ID string } `json:"result"`
	}
	if err := apiJSON(ctx, c.hc, "POST", c.base+"/zones/"+z+"/dns_records", c.hdr(), map[string]any{"type": "TXT", "name": fqdn, "content": value, "ttl": 60}, &r); err != nil {
		return err
	}
	c.mu.Lock()
	if c.ids == nil {
		c.ids = map[string]string{}
	}
	c.ids[value] = z + "/dns_records/" + r.Result.ID
	c.mu.Unlock()
	return nil
}

func (c *cloudflare) cleanup(ctx context.Context, _ string, values []string) error {
	var errs []error
	for _, v := range values {
		errs = append(errs, c.remove(ctx, v))
	}
	return errors.Join(errs...)
}

func (c *cloudflare) remove(ctx context.Context, value string) error {
	c.mu.Lock()
	id := c.ids[value]
	delete(c.ids, value)
	c.mu.Unlock()
	if id == "" {
		return nil
	}
	return apiJSON(ctx, c.hc, "DELETE", c.base+"/zones/"+id, c.hdr(), nil, nil)
}

// deSEC: https://desec.readthedocs.io/en/latest/dns/rrsets.html
type desec struct {
	token, base string
	hc          *http.Client
}

func (d *desec) hdr() map[string]string {
	return map[string]string{"Authorization": "Token " + d.token}
}

func (d *desec) split(ctx context.Context, fqdn string) (zone, sub string, err error) {
	var r []struct {
		Name string `json:"name"`
	}
	if err := apiJSON(ctx, d.hc, "GET", d.base+"/domains/?owns_qname="+url.QueryEscape(fqdn), d.hdr(), nil, &r); err != nil {
		return "", "", err
	}
	if len(r) == 0 {
		return "", "", fmt.Errorf("desec: no domain owns %s", fqdn)
	}
	return r[0].Name, strings.TrimSuffix(strings.TrimSuffix(fqdn, r[0].Name), "."), nil
}

func (d *desec) set(ctx context.Context, fqdn string, records []string) error {
	zone, sub, err := d.split(ctx, fqdn)
	if err != nil {
		return err
	}
	// PUT on the rrset list creates, replaces or (empty records) deletes
	return apiJSON(ctx, d.hc, "PUT", d.base+"/domains/"+zone+"/rrsets/", d.hdr(),
		[]map[string]any{{"subname": sub, "type": "TXT", "ttl": 3600, "records": records}}, nil)
}

func (d *desec) present(ctx context.Context, fqdn string, values []string) error {
	return d.set(ctx, fqdn, quoted(values))
}
func (d *desec) cleanup(ctx context.Context, fqdn string, _ []string) error {
	return d.set(ctx, fqdn, []string{})
}

func quoted(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = `"` + v + `"`
	}
	return out
}

// Hetzner DNS in the Hetzner Console (Cloud API):
// https://docs.hetzner.cloud/reference/cloud#zone-rrset-actions
type hetzner struct {
	token, base string
	hc          *http.Client
}

func (h *hetzner) call(ctx context.Context, fqdn, action string, values []string) error {
	hdr := map[string]string{"Authorization": "Bearer " + h.token}
	for _, z := range zoneCandidates(fqdn) {
		var r struct {
			Zones []struct {
				Name string `json:"name"`
			} `json:"zones"`
		}
		if err := apiJSON(ctx, h.hc, "GET", h.base+"/zones?name="+url.QueryEscape(z), hdr, nil, &r); err != nil {
			return err
		}
		if len(r.Zones) == 0 {
			continue
		}
		recs := []map[string]string{}
		for _, v := range quoted(values) {
			recs = append(recs, map[string]string{"value": v})
		}
		body := map[string]any{"records": recs}
		if action == "add_records" {
			body["ttl"] = 60
		}
		sub := strings.TrimSuffix(fqdn, "."+z)
		return apiJSON(ctx, h.hc, "POST", h.base+"/zones/"+z+"/rrsets/"+sub+"/TXT/actions/"+action, hdr, body, nil)
	}
	return fmt.Errorf("hetzner: no zone for %s", fqdn)
}

func (h *hetzner) present(ctx context.Context, fqdn string, values []string) error {
	return h.call(ctx, fqdn, "add_records", values)
}
func (h *hetzner) cleanup(ctx context.Context, fqdn string, values []string) error {
	return h.call(ctx, fqdn, "remove_records", values)
}

// DuckDNS: https://www.duckdns.org/spec.jsp – one TXT per domain, valid for
// all names below it.
type duckdns struct {
	token, base string
	hc          *http.Client
}

func (d *duckdns) call(ctx context.Context, fqdn, txt string, clear bool) error {
	name := strings.TrimSuffix(strings.TrimSuffix(fqdn, "."), ".duckdns.org")
	if i := strings.LastIndex(name, "."); i >= 0 {
		name = name[i+1:]
	}
	q := url.Values{"domains": {name}, "token": {d.token}, "txt": {txt}}
	if clear {
		q.Set("clear", "true")
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", d.base+"/update?"+q.Encode(), nil)
	resp, err := d.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if !strings.HasPrefix(strings.TrimSpace(string(b)), "OK") {
		return fmt.Errorf("duckdns: %s", strings.TrimSpace(string(b)))
	}
	return nil
}

func (d *duckdns) present(ctx context.Context, fqdn string, values []string) error {
	if len(values) != 1 {
		return errors.New("duckdns: holds only one TXT record – use one certificate per name")
	}
	return d.call(ctx, fqdn, values[0], false)
}
func (d *duckdns) cleanup(ctx context.Context, fqdn string, _ []string) error {
	return d.call(ctx, fqdn, "", true)
}

// hook runs a script: hook present|cleanup <fqdn> <value>.
type hook string

func (h hook) run(ctx context.Context, action, fqdn, value string) error {
	out, err := exec.CommandContext(ctx, string(h), action, fqdn, value).CombinedOutput()
	if err != nil {
		return fmt.Errorf("dns hook %s: %v: %s", action, err, strings.TrimSpace(string(out)))
	}
	return nil
}
func (h hook) each(ctx context.Context, action, f string, values []string) error {
	var errs []error
	for _, v := range values {
		errs = append(errs, h.run(ctx, action, f, v))
	}
	return errors.Join(errs...)
}
func (h hook) present(ctx context.Context, f string, v []string) error {
	return h.each(ctx, "present", f, v)
}
func (h hook) cleanup(ctx context.Context, f string, v []string) error {
	return h.each(ctx, "cleanup", f, v)
}
