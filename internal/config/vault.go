package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	mpvcrypto "github.com/KevinGandalf/mpvpn-Full/internal/crypto"
	"gopkg.in/yaml.v3"
)

func IsVault(data []byte) bool {
	return strings.HasPrefix(strings.TrimSpace(string(data)), "MPVN1:")
}

func LoadWithPassword(path, password string) (*Config, error) {
	data, err := readMaybeVault(path, password)
	if err != nil && os.IsNotExist(err) {
		if alt := VaultPath(path); alt != path {
			data, err = readMaybeVault(alt, password)
		}
	}
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func readMaybeVault(path, password string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !IsVault(data) {
		return data, nil
	}
	if strings.TrimSpace(password) == "" {
		return nil, fmt.Errorf("encrypted config %s requires -vault-password or MPVPN_VAULT_PASSWORD", path)
	}
	return mpvcrypto.OpenVault(strings.TrimSpace(string(data)), password)
}

func SaveVault(c *Config, path, password string) error {
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return err
	}
	raw, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return WriteVaultBytes(path, raw, password)
}

func EncryptFile(src, dst, password string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if IsVault(data) {
		return fmt.Errorf("%s is already encrypted", src)
	}
	if _, err := Parse(data); err != nil {
		return err
	}
	return WriteVaultBytes(dst, data, password)
}

func WriteVaultBytes(path string, yamlBytes []byte, password string) error {
	sealed, err := mpvcrypto.SealVault(yamlBytes, password)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil && filepath.Dir(path) != "." {
		return err
	}
	return os.WriteFile(path, []byte(sealed+"\n"), 0600)
}

func VaultPath(configPath string) string {
	if strings.HasSuffix(configPath, ".vault") {
		return configPath
	}
	if strings.HasSuffix(configPath, ".yaml") {
		return strings.TrimSuffix(configPath, ".yaml") + ".vault"
	}
	if strings.HasSuffix(configPath, ".yml") {
		return strings.TrimSuffix(configPath, ".yml") + ".vault"
	}
	return configPath + ".vault"
}

func PasswordFromEnv(configPath string) string {
	if v := os.Getenv("MPVPN_VAULT_PASSWORD"); v != "" {
		return v
	}
	return PasswordFromFile(configPath)
}

// PasswordFromFile reads the password stored in vault.env next to the vault:
// with it the service unlocks the vault by itself after a reboot.
func PasswordFromFile(configPath string) string {
	p := filepath.Join(filepath.Dir(VaultPath(configPath)), "vault.env")
	data, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "MPVPN_VAULT_PASSWORD" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
