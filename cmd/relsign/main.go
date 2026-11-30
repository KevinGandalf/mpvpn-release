// Command relsign signs and verifies release files (update manifest, image
// checksums, boot files) with the Ed25519 release key. It is the part of
// cmd/keygen that the image and release builds need – without the license
// issuing and key delegation commands, which stay with the license operator.
//
//	MPVPN_SIGNING_KEY=<base64> [MPVPN_SIGNING_CERT=<cert line>] relsign sign -in FILE [-out FILE.sig]
//	relsign verify -in FILE -sig FILE.sig [-pub <base64 public key>]
//
// With MPVPN_SIGNING_CERT (a subkey certified by the offline release key, see
// docs/supply-chain.md) the certificate line is appended to the signature, as
// keygen sign does. verify checks against the release key built into mpvpn-pro
// unless -pub is given or the file is root-signed by MPVPN_SIGNING_KEY.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/update"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "sign":
		fs := flag.NewFlagSet("sign", flag.ExitOnError)
		in := fs.String("in", "", "file to sign")
		out := fs.String("out", "", "signature path (default: IN.sig)")
		_ = fs.Parse(os.Args[2:])
		if *in == "" {
			fatal(fmt.Errorf("sign -in required"))
		}
		priv := signingKey()
		data, err := os.ReadFile(*in)
		if err != nil {
			fatal(err)
		}
		text, err := signature(priv, data, os.Getenv("MPVPN_SIGNING_CERT"), time.Now())
		if err != nil {
			fatal(err)
		}
		if *out == "" {
			*out = *in + ".sig"
		}
		if err := os.WriteFile(*out, []byte(text), 0o644); err != nil {
			fatal(err)
		}
		fmt.Println(*out)
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		in := fs.String("in", "", "file")
		sigPath := fs.String("sig", "", "signature file")
		pubB64 := fs.String("pub", "", "base64 public key (default: the release key built into mpvpn-pro)")
		_ = fs.Parse(os.Args[2:])
		data, err := os.ReadFile(*in)
		if err != nil {
			fatal(err)
		}
		sigRaw, err := os.ReadFile(*sigPath)
		if err != nil {
			fatal(err)
		}
		if *pubB64 != "" {
			defer update.UseReleaseKey(*pubB64)()
		} else if !strings.Contains(strings.TrimSpace(string(sigRaw)), "\n") && os.Getenv("MPVPN_SIGNING_KEY") != "" {
			// root-signed file: check against the given signing key
			defer update.UseReleaseKey(base64.StdEncoding.EncodeToString(signingKey().Public().(ed25519.PublicKey)))()
		}
		if err := update.VerifySig(data, string(sigRaw)); err != nil {
			fatal(err)
		}
		fmt.Println("ok")
	default:
		usage()
	}
}

// signature returns the signature file content: base64 signature, plus the
// delegation certificate line when cert is set (checked against the release
// root, the signing key and its expiry).
func signature(priv ed25519.PrivateKey, data []byte, cert string, now time.Time) (string, error) {
	text := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)) + "\n"
	cert = strings.TrimSpace(cert)
	if cert == "" {
		return text, nil
	}
	root, err := releaseRoot()
	if err != nil {
		return "", err
	}
	d, err := update.ParseDelegation(cert, root)
	if err != nil {
		return "", fmt.Errorf("MPVPN_SIGNING_CERT: %w", err)
	}
	if d.Key != base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)) {
		return "", fmt.Errorf("MPVPN_SIGNING_CERT certifies another key than MPVPN_SIGNING_KEY")
	}
	if now.After(d.NotAfter) {
		return "", fmt.Errorf("MPVPN_SIGNING_CERT expired on %s – certify a new subkey with the offline key", d.NotAfter.Format("2006-01-02"))
	}
	return text + cert + "\n", nil
}

func signingKey() ed25519.PrivateKey {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("MPVPN_SIGNING_KEY")))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		fatal(fmt.Errorf("set MPVPN_SIGNING_KEY to the base64 Ed25519 release (sub)key"))
	}
	return ed25519.PrivateKey(raw)
}

// releaseRoot: MPVPN_RELEASE_ROOT (base64 public key) or the key built into mpvpn-pro.
func releaseRoot() (ed25519.PublicKey, error) {
	if v := strings.TrimSpace(os.Getenv("MPVPN_RELEASE_ROOT")); v != "" {
		raw, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid MPVPN_RELEASE_ROOT")
		}
		return raw, nil
	}
	return update.ReleaseKey()
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: relsign sign -in FILE [-out SIG] | relsign verify -in FILE -sig SIG [-pub KEY]")
	os.Exit(2)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
