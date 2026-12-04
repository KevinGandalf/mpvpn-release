package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNeedFirstRun(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if !NeedFirstRun(p) {
		t.Fatal("missing files should need setup")
	}
	if err := os.WriteFile(filepath.Join(dir, "config.vault"), []byte("MPVN1:x"), 0600); err != nil {
		t.Fatal(err)
	}
	if NeedFirstRun(p) {
		t.Fatal("vault present → no setup")
	}
}

func TestMarkDoneBlocks(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	if err := markDone(p); err != nil {
		t.Fatal(err)
	}
	if NeedFirstRun(p) {
		t.Fatal("done marker should block")
	}
	err := Run(Options{OutPath: p, Addr: "127.0.0.1:0"})
	if err == nil {
		t.Fatal("expected refuse")
	}
}

func TestGenerateWGKey(t *testing.T) {
	priv, pub, err := GenerateWGKey()
	if err != nil || priv == "" || pub == "" || priv == pub {
		t.Fatalf("keys %v %s %s", err, priv, pub)
	}
}

func TestPrimaryIPv4(t *testing.T) {
	ip := primaryIPv4()
	if ip == "" {
		t.Fatal("empty")
	}
}

func TestGenerateVaultPassword(t *testing.T) {
	for _, n := range []int{64, 128, 256, 512} {
		p, err := GenerateVaultPassword(n)
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != n {
			t.Fatalf("len %d want %d", len(p), n)
		}
		for _, c := range p {
			ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
			if !ok {
				t.Fatalf("unsafe char %q", c)
			}
		}
	}
	if _, err := GenerateVaultPassword(32); err == nil {
		t.Fatal("expected reject")
	}
}

func TestToConfigAdminPassword(t *testing.T) {
	f := form{
		Password: "vaultpass-ok", Password2: "vaultpass-ok",
		AdminPassword: "adminpass-ok", AdminPassword2: "adminpass-ok",
		TUNName: "mpvpn0", TUNMTU: 1420, TUNAddress: "10.99.0.1/24",
		Strategy: "sticky", Listen: "127.0.0.1:8080",
	}
	cfg, vault, err := f.toConfig()
	if err != nil {
		t.Fatal(err)
	}
	if vault != "vaultpass-ok" {
		t.Fatal(vault)
	}
	if !cfg.Admin.Enabled || !strings.HasPrefix(cfg.Admin.PasswordHash, "$2a$") && !strings.HasPrefix(cfg.Admin.PasswordHash, "$2b$") {
		t.Fatalf("expected bcrypt hash, got %q enabled=%v", cfg.Admin.PasswordHash, cfg.Admin.Enabled)
	}
}

func wizardForm(up formUplink) form {
	return form{
		Password: "vaultpass-ok", Password2: "vaultpass-ok",
		AdminPassword: "adminpass-ok", AdminPassword2: "adminpass-ok",
		TUNName: "mpvpn0", TUNMTU: 1420, TUNAddress: "10.99.0.1/24",
		Strategy: "sticky", Listen: "127.0.0.1:8080",
		Uplinks: []formUplink{up},
	}
}

const wizWGQuick = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.73.237.193/32,fc00::2/128\n[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAllowedIPs = 0.0.0.0/0,::/0\nEndpoint = 185.209.196.73:51820\n"

// A pasted provider file with an empty local_ip takes the file's Address.
func TestWizardWGQuickLocalIP(t *testing.T) {
	cfg, _, err := wizardForm(formUplink{Name: "mullvad", Weight: 100, Conf: wizWGQuick}).toConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Uplinks[0].LocalIP.String(); got != "10.73.237.193" {
		t.Fatalf("local_ip = %s", got)
	}
}

func TestWizardRejectsBrokenWGQuick(t *testing.T) {
	broken := "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAllowedIPs = 0.0.0.0/0\n"
	if _, _, err := wizardForm(formUplink{Name: "x", Weight: 1, Conf: broken}).toConfig(); err == nil {
		t.Fatal("wg-quick without PrivateKey accepted")
	}
	if _, _, err := wizardForm(formUplink{Name: "x", Weight: 1, Conf: "private_key=abc"}).toConfig(); err == nil {
		t.Fatal("UAPI conf without local_ip accepted")
	}
}

func TestGroupHex(t *testing.T) {
	if got := groupHex("ABCDEF"); got != "AB:CD:EF" {
		t.Fatal(got)
	}
}

// An extra, completely empty uplink card is ignored; a card with a file but
// without a name, or an IPv6-only Address, gets a clear error.
func TestWizardUplinkCards(t *testing.T) {
	f := wizardForm(formUplink{Name: "mullvad", Weight: 100, Conf: wizWGQuick})
	f.Uplinks = append(f.Uplinks, formUplink{Weight: 100})
	cfg, _, err := f.toConfig()
	if err != nil || len(cfg.Uplinks) != 1 {
		t.Fatalf("empty card: %v %d", err, len(cfg.Uplinks))
	}
	if _, _, err := wizardForm(formUplink{Weight: 100, Conf: wizWGQuick}).toConfig(); err == nil || err.Error() != "uplink #1: name missing" {
		t.Fatalf("no name: %v", err)
	}
	if _, _, err := wizardForm(formUplink{Name: "x", Weight: 100}).toConfig(); err == nil || !strings.Contains(err.Error(), "configuration missing") {
		t.Fatalf("no conf: %v", err)
	}
	v6 := strings.Replace(wizWGQuick, "10.73.237.193/32,", "", 1)
	if _, _, err := wizardForm(formUplink{Name: "x", Weight: 100, Conf: v6}).toConfig(); err == nil || !strings.Contains(err.Error(), "local_ip missing") {
		t.Fatalf("v6 only: %v", err)
	}
}
