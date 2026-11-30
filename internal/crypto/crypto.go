package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32

	saltLen  = 16
	nonceLen = 12

	encPrefix   = "ENC1:"
	vaultPrefix = "MPVN1:"
)

// Encrypt encrypts plaintext using AES-256-GCM with a key derived from password via Argon2id.
func Encrypt(plaintext []byte, password string) (string, error) {
	if len(password) == 0 {
		return "", errors.New("empty password")
	}
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	key := deriveKey(password, salt)
	return sealAES(plaintext, key, salt)
}

// Decrypt decrypts a value produced by Encrypt.
func Decrypt(encoded string, password string) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("empty password")
	}
	salt, nonce, ct, err := splitCiphertext(encoded, encPrefix, nonceLen)
	if err != nil {
		return nil, err
	}
	key := deriveKey(password, salt)
	return openAES(ct, key, nonce)
}

// EncryptWithKey encrypts with a raw 32-byte key (at-rest master key).
func EncryptWithKey(plaintext, key []byte) (string, error) {
	if len(key) != argonKeyLen {
		return "", errors.New("master key must be 32 bytes")
	}
	salt := make([]byte, saltLen) // unused for KDF but kept for format stability
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	return sealAES(plaintext, key, salt)
}

// DecryptWithKey decrypts a value produced by EncryptWithKey.
func DecryptWithKey(encoded string, key []byte) ([]byte, error) {
	if len(key) != argonKeyLen {
		return nil, errors.New("master key must be 32 bytes")
	}
	_, nonce, ct, err := splitCiphertext(encoded, encPrefix, nonceLen)
	if err != nil {
		return nil, err
	}
	return openAES(ct, key, nonce)
}

// IsEncrypted reports whether s uses the at-rest encryption prefix.
func IsEncrypted(s string) bool {
	return strings.HasPrefix(s, encPrefix)
}

// SealVault encrypts an export blob with XChaCha20-Poly1305 (password via Argon2id).
func SealVault(plaintext []byte, password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("vault password must be at least 8 characters")
	}
	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", err
	}
	key := deriveKey(password, salt)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nil, nonce, plaintext, nil)
	combined := append(append(salt, nonce...), ct...)
	return vaultPrefix + base64.StdEncoding.EncodeToString(combined), nil
}

// OpenVault decrypts a blob produced by SealVault.
func OpenVault(encoded, password string) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("empty password")
	}
	salt, nonce, ct, err := splitCiphertext(encoded, vaultPrefix, chacha20poly1305.NonceSizeX)
	if err != nil {
		return nil, err
	}
	key := deriveKey(password, salt)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, errors.New("vault decryption failed (wrong password?)")
	}
	return pt, nil
}

func RandomKey() ([]byte, error) {
	key := make([]byte, argonKeyLen)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	return key, nil
}

// LoadOrCreateMasterKey loads a 32-byte key from path or creates one (mode 0600).
func LoadOrCreateMasterKey(path string) ([]byte, error) {
	if path == "" {
		path = "/etc/mpvpn/master.key"
	}
	if data, err := os.ReadFile(path); err == nil {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err == nil && len(raw) == argonKeyLen {
			return raw, nil
		}
		if len(data) == argonKeyLen {
			return data, nil
		}
		return nil, errors.New("master key file is corrupt")
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	key, err := RandomKey()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create master key dir: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(key) + "\n"
	if err := os.WriteFile(path, []byte(encoded), 0600); err != nil {
		return nil, fmt.Errorf("write master key: %w", err)
	}
	return key, nil
}

func sealAES(plaintext, key, salt []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	combined := append(append(salt, nonce...), ct...)
	return encPrefix + base64.StdEncoding.EncodeToString(combined), nil
}

func openAES(ciphertext, key, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("decryption failed (wrong key?)")
	}
	return pt, nil
}

func splitCiphertext(encoded, prefix string, nLen int) (salt, nonce, ct []byte, err error) {
	raw := encoded
	if strings.HasPrefix(encoded, prefix) {
		raw = encoded[len(prefix):]
	}
	combined, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("base64 decode: %w", err)
	}
	if len(combined) < saltLen+nLen+1 {
		return nil, nil, nil, errors.New("ciphertext too short")
	}
	salt = combined[:saltLen]
	nonce = combined[saltLen : saltLen+nLen]
	ct = combined[saltLen+nLen:]
	return salt, nonce, ct, nil
}

func deriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
}
