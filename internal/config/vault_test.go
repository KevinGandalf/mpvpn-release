package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVaultRoundTrip(t *testing.T) {
	src := writeTemp(t, `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
`)
	dst := filepath.Join(t.TempDir(), "config.vault")
	if err := EncryptFile(src, dst, "test-pass-123"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(dst)
	if !IsVault(raw) {
		t.Fatal("expected vault prefix")
	}
	cfg, err := LoadWithPassword(dst, "test-pass-123")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Uplinks[0].Name != "wg-test" {
		t.Fatalf("name %s", cfg.Uplinks[0].Name)
	}
	if _, err := LoadWithPassword(dst, "wrong-password"); err == nil {
		t.Fatal("wrong password")
	}
}

// SIGHUP reload must find the vault the same way startup does: explicit
// password (not only the env var) and the .yaml -> .vault fallback.
func TestLoadRulesOnlyVaultFallbackAndPassword(t *testing.T) {
	t.Setenv("MPVPN_VAULT_PASSWORD", "")
	src := writeTemp(t, `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
rules:
  - match: { dst_port: 443 }
    uplink: wg-test
`)
	dir := t.TempDir()
	if err := EncryptFile(src, filepath.Join(dir, "config.vault"), "pw-xyz-123"); err != nil {
		t.Fatal(err)
	}
	rules, _, _, _, err := LoadRulesOnly(filepath.Join(dir, "config.yaml"), "pw-xyz-123")
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(rules) != 1 || rules[0].Uplink != "wg-test" {
		t.Fatalf("rules = %+v", rules)
	}
	if _, _, _, _, err := LoadRulesOnly(filepath.Join(dir, "config.vault"), "wrong"); err == nil {
		t.Fatal("wrong password must fail")
	}
}

func TestLoadRulesOnlyAppliesDefaults(t *testing.T) {
	src := writeTemp(t, `
tun:
  address: 10.99.0.1/24
uplinks:
  - name: wg-test
    conf: "private_key=abc"
    local_ip: 10.10.0.2
`)
	_, _, dns, _, err := LoadRulesOnly(src, "")
	if err != nil {
		t.Fatal(err)
	}
	if dns.TunnelDNS == "" {
		t.Fatal("reload left tunnel_dns empty; startup default not applied")
	}
}
