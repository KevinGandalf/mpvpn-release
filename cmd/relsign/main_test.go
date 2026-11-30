package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/update"
)

func TestSignatureRootAndSubkey(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	subPub, subPriv, _ := ed25519.GenerateKey(rand.Reader)
	rootB64 := base64.StdEncoding.EncodeToString(rootPub)
	t.Setenv("MPVPN_RELEASE_ROOT", rootB64)
	defer update.UseReleaseKey(rootB64)()
	data := []byte("manifest")
	now := time.Now()

	// root-signed: one line, verifies against the root
	s, err := signature(rootPriv, data, "", now)
	if err != nil || strings.Count(s, "\n") != 1 {
		t.Fatalf("root signature %q %v", s, err)
	}
	if err := update.VerifySig(data, s); err != nil {
		t.Fatal(err)
	}

	// subkey with certificate: two lines, verifies against the root
	cert := update.Certify(rootPriv, subPub, "ci-test", now.Add(24*time.Hour))
	s, err = signature(subPriv, data, cert, now)
	if err != nil || strings.Count(s, "\n") != 2 {
		t.Fatalf("subkey signature %q %v", s, err)
	}
	if err := update.VerifySig(data, s); err != nil {
		t.Fatal(err)
	}
	if update.VerifySig([]byte("other"), s) == nil {
		t.Fatal("tampered data verified")
	}

	// wrong key for the certificate, expired certificate
	if _, err := signature(rootPriv, data, cert, now); err == nil {
		t.Fatal("certificate for another key accepted")
	}
	if _, err := signature(subPriv, data, cert, now.Add(48*time.Hour)); err == nil {
		t.Fatal("expired certificate accepted")
	}
}
