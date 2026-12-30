//go:build obfs

// Obfuscation is compiled in only with -tags obfs (the release build). The
// RAM-disk image is built without it, so the appliance carries no obfuscation
// code for now.

package main

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/certs"
	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/obfuscation"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

const obfsBuiltIn = true

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

type obfCloser struct{ s *obfuscation.Server }

func (c obfCloser) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return c.s.Shutdown(ctx)
}

func startObfuscation(cfg *config.Config, upSet *uplink.Set) io.Closer {
	// Independent entitlement gate for the relay data path (code-protection.md).
	o := cfg.Obfuscation
	target := uplink.ObfuscationTarget(upSet.Snapshot(), o.Target)
	if target != o.Target {
		slog.Info("obfuscation: attached to wireguard bind", "target", target)
	}
	srv := obfuscation.NewWithOptions(obfuscation.Options{
		Mode: o.Mode, Listen: o.Listen, Target: target, Token: o.Token,
		Path: o.Path, Domain: o.Domain, Cache: o.Cache, Decoy: o.Decoy,
		Managed: func(name string) *tls.Certificate { return certMgr.For(certs.UseObfs, name) },
	})
	obfsPin = srv.Fingerprint
	go func() {
		if err := srv.Start(); err != nil {
			slog.Warn("obfuscation server failed to start", "error", err)
		}
	}()
	return obfCloser{srv}
}
