package uplink

import (
	"log/slog"
	"testing"

	"github.com/KevinGandalf/mpvpn-Full/internal/ikev2conf"
	ipsec "github.com/n0madic/go-ipsec"
)

// With the system roots the server name must be compared, or any public
// certificate would do.
func TestIPsecServerNameChecked(t *testing.T) {
	for conf, want := range map[string]ipsec.Identity{
		"Server = vpn.example.net\nUsername = u\nPassword = p":                     ipsec.FQDN("vpn.example.net"),
		"Server = 203.0.113.5:4500\nUsername = u\nPassword = p":                    identity("203.0.113.5"),
		"Server = vpn.example.net\nRemoteID = gw.test\nUsername = u\nPassword = p": ipsec.FQDN("gw.test"),
		"Server = vpn.example.net\nLocalID = me\nPSK = long-enough-secret":         {},
	} {
		c, err := ikev2conf.Parse("[IKEv2]\n" + conf + "\n")
		if err != nil {
			t.Fatal(err)
		}
		ic, err := buildIPsecConfig(c, 1400, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		if ic.RemoteID.String() != want.String() {
			t.Errorf("%q: RemoteID %v, want %v", conf, ic.RemoteID, want)
		}
	}
}
