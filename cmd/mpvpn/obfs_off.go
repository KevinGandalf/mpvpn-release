//go:build !obfs

package main

import (
	"io"
	"log/slog"

	"github.com/KevinGandalf/mpvpn-Full/internal/config"
	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

const obfsBuiltIn = false

func startObfuscation(_ *config.Config, _ *uplink.Set) io.Closer {
	slog.Warn("obfuscation is enabled in the config but this build does not include it (built without -tags obfs)")
	return nil
}
