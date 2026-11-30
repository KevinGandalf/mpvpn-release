//go:build !obfs

package uplink

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/KevinGandalf/mpvpn-Full/internal/transport"
	"golang.zx2c4.com/wireguard/conn"
)

// bindFor returns the default UDP bind. Without -tags obfs an uplink that asks
// for obfuscation ([Obfuscation] section) is rejected rather than silently
// falling back to plain WireGuard.
func bindFor(name, rawConf string) (conn.Bind, error) {
	if usesObfuscation(rawConf) {
		return nil, fmt.Errorf("uplink %s uses obfuscation, which this build does not include (built without -tags obfs)", name)
	}
	return conn.NewDefaultBind(), nil
}

// httpsTransport: the HTTPS wrapper is only in builds with -tags obfs.
func httpsTransport(string) (func(ctx context.Context) (transport.Packet, error), error) {
	return nil, errors.New("[Transport] Order lists https, which this build does not include (built without -tags obfs)")
}

// usesObfuscation reports whether the raw config carries an [Obfuscation]
// section.
func usesObfuscation(rawConf string) bool {
	for _, line := range strings.Split(rawConf, "\n") {
		if strings.EqualFold(strings.TrimSpace(line), "[obfuscation]") {
			return true
		}
	}
	return false
}
