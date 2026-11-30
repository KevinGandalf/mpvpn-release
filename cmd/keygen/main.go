// Command keygen generates the Ed25519 release signing key and signs,
// verifies and delegates release signatures (update manifests, images).
//
//	go run ./cmd/keygen generate -out release.private
package main

import (
	"crypto/ed25519"
	"crypto/rand"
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
		fmt.Fprintf(os.Stderr, "usage: keygen generate|sign|verify|delegate\n")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "generate":
		fs := flag.NewFlagSet("generate", flag.ExitOnError)
		out := fs.String("out", "release.private", "output path for base64 private key")
		_ = fs.Parse(os.Args[2:])
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fatal(err)
		}
		if err := os.WriteFile(*out, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0600); err != nil {
			fatal(err)
		}
		fmt.Printf("private key written to %s (keep secret)\n", *out)
		fmt.Printf("embed this public key as the release key (internal/update):\n  %s\n", base64.StdEncoding.EncodeToString(pub))
	case "sign":
		fs := flag.NewFlagSet("sign", flag.ExitOnError)
		in := fs.String("in", "", "file to sign")
		out := fs.String("out", "", "output signature path (default: IN.sig)")
		_ = fs.Parse(os.Args[2:])
		if *in == "" {
			fatal(fmt.Errorf("sign -in required"))
		}
		priv := mustSigningKey()
		data, err := os.ReadFile(*in)
		if err != nil {
			fatal(err)
		}
		sig := ed25519.Sign(priv, data)
		if *out == "" {
			*out = *in + ".sig"
		}
		text := base64.StdEncoding.EncodeToString(sig) + "\n"
		if cert := strings.TrimSpace(os.Getenv("MPVPN_SIGNING_CERT")); cert != "" {
			// subkey of the offline release key: ship the delegation certificate along
			pub, err := releaseRoot()
			if err != nil {
				fatal(err)
			}
			d, err := update.ParseDelegation(cert, pub)
			if err != nil {
				fatal(fmt.Errorf("MPVPN_SIGNING_CERT: %w", err))
			}
			if d.Key != base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)) {
				fatal(fmt.Errorf("MPVPN_SIGNING_CERT certifies another key than MPVPN_SIGNING_KEY"))
			}
			if time.Now().After(d.NotAfter) {
				fatal(fmt.Errorf("MPVPN_SIGNING_CERT expired on %s – certify a new subkey with the offline key", d.NotAfter.Format("2006-01-02")))
			}
			text += cert + "\n"
		}
		if err := os.WriteFile(*out, []byte(text), 0644); err != nil {
			fatal(err)
		}
		fmt.Println(*out)
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		in := fs.String("in", "", "file")
		sigPath := fs.String("sig", "", "signature file")
		pubB64 := fs.String("pub", "", "base64 public key (default: MPVPN_SIGNING_KEY's public half)")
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
			defer update.UseReleaseKey(base64.StdEncoding.EncodeToString(mustSigningKey().Public().(ed25519.PublicKey)))()
		} // else: the release key built into mpvpn-pro
		if err := update.VerifySig(data, string(sigRaw)); err != nil {
			fatal(err)
		}
		fmt.Println("ok")
	case "delegate":
		// Offline: the root release key certifies a CI signing subkey.
		//   keygen generate -out ci-sub.key          (subkey; goes into MPVPN_SIGNING_KEY)
		//   keygen delegate -root root.key -sub-key ci-sub.key -id ci-2026 -days 365
		// prints the certificate line for MPVPN_SIGNING_CERT.
		fs := flag.NewFlagSet("delegate", flag.ExitOnError)
		rootFile := fs.String("root", "", "file with the base64 root release key (offline)")
		subFile := fs.String("sub-key", "", "file with the base64 subkey (its public half is certified)")
		subPub := fs.String("sub-pub", "", "or: base64 public subkey")
		id := fs.String("id", "", "certificate id (e.g. ci-2026)")
		days := fs.Int("days", 365, "validity for new updates in days")
		_ = fs.Parse(os.Args[2:])
		root := readKeyFile(*rootFile)
		var pub ed25519.PublicKey
		switch {
		case *subFile != "":
			pub = readKeyFile(*subFile).Public().(ed25519.PublicKey)
		case *subPub != "":
			raw, err := base64.StdEncoding.DecodeString(*subPub)
			if err != nil || len(raw) != ed25519.PublicKeySize {
				fatal(fmt.Errorf("invalid -sub-pub"))
			}
			pub = raw
		default:
			fatal(fmt.Errorf("-sub-key or -sub-pub required"))
		}
		if *id == "" || *days < 1 {
			fatal(fmt.Errorf("-id and -days required"))
		}
		rootPub, _ := update.ReleaseKey()
		if !root.Public().(ed25519.PublicKey).Equal(rootPub) {
			fmt.Fprintln(os.Stderr, "warning: this root key is not the release key built into mpvpn-pro")
		}
		fmt.Println(update.Certify(root, pub, *id, time.Now().Add(time.Duration(*days)*24*time.Hour)))
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

func mustSigningKey() ed25519.PrivateKey {
	keyB64 := os.Getenv("MPVPN_SIGNING_KEY")
	if keyB64 == "" {
		fatal(fmt.Errorf("set MPVPN_SIGNING_KEY to the base64 private key"))
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyB64))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		fatal(fmt.Errorf("invalid MPVPN_SIGNING_KEY"))
	}
	return ed25519.PrivateKey(raw)
}

func readKeyFile(path string) ed25519.PrivateKey {
	if path == "" {
		fatal(fmt.Errorf("key file required"))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		fatal(fmt.Errorf("%s: not a base64 Ed25519 private key", path))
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

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
