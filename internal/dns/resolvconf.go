package dns

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"strings"
)

// ResolverCheck reports whether the system resolver configuration (resolv.conf)
// sends queries to MPVPN's local DNS listener. Domain rules and lists only
// match names resolved through that listener, and queries sent anywhere else
// bypass the tunnel. It returns the nameservers found and whether one of them
// is the listener. A listener on a port other than 53 can never be used by
// resolv.conf, which only speaks port 53.
func ResolverCheck(resolvConf, local string) (nameservers []string, ok bool) {
	host, port, err := net.SplitHostPort(local)
	if err != nil {
		return nil, false
	}
	listen, _ := netip.ParseAddr(host)
	f, err := os.Open(resolvConf)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		nameservers = append(nameservers, fields[1])
		ns, err := netip.ParseAddr(fields[1])
		if err != nil || port != "53" {
			continue
		}
		// a wildcard listener (0.0.0.0:53) answers on loopback as well
		if ns == listen || (listen.IsUnspecified() && ns.IsLoopback()) {
			ok = true
		}
	}
	return nameservers, ok
}
