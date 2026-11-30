package dns

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// DNS over HTTPS (DoH) lets a LAN device resolve names past MPVPN: Split DNS
// never sees them, so domain rules cannot match, and the answers come from a
// resolver the device picked. With DoH blocking on (the default) MPVPN
//
//   - answers the canary domain use-application-dns.net with NXDOMAIN – the
//     documented signal that makes Firefox switch its automatic DoH off,
//   - answers mask.icloud.com / mask-h2.icloud.com with NXDOMAIN – Apple's
//     documented way for a network to switch iCloud Private Relay off,
//   - answers the host names of well-known public DoH services with NXDOMAIN,
//     so browsers and apps fall back to the system resolver (= MPVPN),
//
// and the firewall rejects HTTPS to the well-known DoH addresses from the LAN
// (stack.DoHAddrs). Queries of the MPVPN host itself (loopback, own addresses)
// are never blocked – the Direct target uses DoH on purpose.

// dohCanary are names whose NXDOMAIN tells the client "this network filters
// DNS, do not bypass it".
var dohCanary = []string{"use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"}

// dohNames are the host names of public DoH resolvers (exact names and their
// subdomains).
var dohNames = []string{
	"dns.google", "dns.google.com", "8888.google", "dns64.dns.google",
	"cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com", "security.cloudflare-dns.com", "family.cloudflare-dns.com",
	"dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "dns12.quad9.net",
	"doh.opendns.com", "doh.familyshield.opendns.com", "dns.umbrella.com",
	"dns.nextdns.io", "doh.mullvad.net", "dns.mullvad.net", "adblock.dns.mullvad.net",
	"dns.adguard.com", "dns.adguard-dns.com", "dns-unfiltered.adguard.com", "unfiltered.adguard-dns.com", "family.adguard-dns.com",
	"doh.cleanbrowsing.org", "doh.dns.sb", "dns.alidns.com", "doh.pub", "doh.360.cn",
	"ordns.he.net", "dns.controld.com", "freedns.controld.com", "doh.libredns.gr", "dns0.eu", "zero.dns0.eu", "open.dns0.eu",
	"dns.digitale-gesellschaft.ch", "dns.switch.ch", "doh.ffmuc.net", "dns.njal.la", "doh.applied-privacy.net",
	"dns.surfsharkdns.com", "doh.xfinity.com", "doh.cox.net", "chromium.dns.nextdns.io",
}

// blockedDoH reports whether a query name is a DoH resolver or canary.
func blockedDoH(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, l := range [][]string{dohCanary, dohNames} {
		for _, d := range l {
			if name == d || strings.HasSuffix(name, "."+d) {
				return true
			}
		}
	}
	return false
}

// ownAddrs caches the host's own addresses (queries from them are MPVPN's).
var ownAddrs struct {
	sync.Mutex
	at  time.Time
	set map[netip.Addr]bool
}

func isOwnAddr(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	ownAddrs.Lock()
	defer ownAddrs.Unlock()
	if time.Since(ownAddrs.at) > 30*time.Second {
		ownAddrs.set = map[netip.Addr]bool{}
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, x := range addrs {
				if p, err := netip.ParsePrefix(x.String()); err == nil {
					ownAddrs.set[p.Addr().Unmap()] = true
				}
			}
		}
		ownAddrs.at = time.Now()
	}
	return ownAddrs.set[a]
}

// clientIsLAN reports whether a query comes from another device (not MPVPN).
func clientIsLAN(addr net.Addr) bool {
	var ip netip.Addr
	switch v := addr.(type) {
	case *net.UDPAddr:
		ip, _ = netip.AddrFromSlice(v.IP)
	case *net.TCPAddr:
		ip, _ = netip.AddrFromSlice(v.IP)
	default:
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return false
		}
		ip = ap.Addr()
	}
	return ip.IsValid() && !isOwnAddr(ip)
}

// SetBlockDoH switches DoH blocking for LAN clients on or off.
func (h *Handler) SetBlockDoH(on bool) { h.blockDoH.Store(on) }
