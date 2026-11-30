package uplink

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DNS upstreams of the direct (WAN) target:
//
//	9.9.9.9 / 9.9.9.9:53                 plain DNS over UDP
//	tls://9.9.9.9#dns.quad9.net          DNS over TLS (port 853); the name after
//	                                     '#' is checked against the certificate
//	                                     (without it, the IP must be in the cert)
//	https://dns.quad9.net/dns-query      DNS over HTTPS (RFC 8484); a host name is
//	                                     resolved once through the system resolver
//
// Every socket carries the fwmark, so it leaves through the WAN like the rest
// of the direct traffic.
type dnsUpstream struct {
	raw  string
	kind string // "udp", "tls", "https"
	addr string // ip:port (udp, tls)
	sni  string // tls server name
	url  string // https
}

// ParseUpstream checks one DNS upstream (see above) and returns its
// canonical form.
func ParseUpstream(s string) (string, error) {
	u, err := parseUpstream(s)
	if err != nil {
		return "", err
	}
	return u.raw, nil
}

func parseUpstream(s string) (dnsUpstream, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "https://"):
		pu, err := url.Parse(s)
		if err != nil || pu.Host == "" {
			return dnsUpstream{}, fmt.Errorf("%q: not a valid DoH URL (e.g. https://dns.quad9.net/dns-query)", s)
		}
		if pu.Path == "" {
			pu.Path = "/dns-query"
		}
		if ip, err := netip.ParseAddr(pu.Hostname()); err == nil && !ip.Is4() {
			return dnsUpstream{}, fmt.Errorf("%q: IPv6 is disabled, use an IPv4 address or a host name", s)
		}
		return dnsUpstream{raw: pu.String(), kind: "https", url: pu.String()}, nil
	case strings.HasPrefix(s, "tls://"):
		rest := strings.TrimPrefix(s, "tls://")
		host, sni, _ := strings.Cut(rest, "#")
		ap, err := hostPortIPv4(host, "853")
		if err != nil {
			return dnsUpstream{}, fmt.Errorf("%q: %v (e.g. tls://9.9.9.9#dns.quad9.net)", s, err)
		}
		sni = strings.TrimSpace(sni)
		if sni != "" && (strings.ContainsAny(sni, "/: ") || !strings.Contains(sni, ".")) {
			return dnsUpstream{}, fmt.Errorf("%q: bad TLS name %q", s, sni)
		}
		raw := "tls://" + ap
		if sni != "" {
			raw += "#" + sni
		}
		return dnsUpstream{raw: raw, kind: "tls", addr: ap, sni: sni}, nil
	default:
		ap, err := hostPortIPv4(strings.TrimPrefix(s, "udp://"), "53")
		if err != nil {
			return dnsUpstream{}, fmt.Errorf("%q: %v (e.g. 9.9.9.9, tls://9.9.9.9#dns.quad9.net or https://dns.quad9.net/dns-query)", s, err)
		}
		return dnsUpstream{raw: ap, kind: "udp", addr: ap}, nil
	}
}

func hostPortIPv4(s, defPort string) (string, error) {
	host, port := s, defPort
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is4() {
		return "", errors.New("needs an IPv4 address")
	}
	var n int
	if _, err := fmt.Sscanf(port, "%d", &n); err != nil || n < 1 || n > 65535 {
		return "", errors.New("bad port")
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// Exchange sends a DNS query for a name whose target is direct to the first
// upstream that answers.
func (d *Direct) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	servers := d.DNSServers()
	if len(servers) == 0 {
		return nil, errors.New("no DNS server for direct")
	}
	var lastErr error
	for _, s := range servers {
		u, err := parseUpstream(s)
		if err != nil {
			lastErr = err
			continue
		}
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		resp, err := d.exchange(qctx, u, query)
		cancel()
		if err == nil {
			return resp, nil
		}
		lastErr = fmt.Errorf("%s: %w", u.raw, err)
	}
	return nil, lastErr
}

func (d *Direct) exchange(ctx context.Context, u dnsUpstream, q []byte) ([]byte, error) {
	dl := net.Dialer{Control: markSocket}
	switch u.kind {
	case "udp":
		c, err := dl.DialContext(ctx, "udp", u.addr)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		}
		if _, err := c.Write(q); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	case "tls":
		raw, err := dl.DialContext(ctx, "tcp", u.addr)
		if err != nil {
			return nil, err
		}
		name := u.sni
		if name == "" {
			name, _, _ = net.SplitHostPort(u.addr)
		}
		c := tls.Client(raw, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12})
		defer c.Close()
		if dl, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		}
		msg := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(msg, uint16(len(q)))
		copy(msg[2:], q)
		if _, err := c.Write(msg); err != nil {
			return nil, err
		}
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, err
		}
		resp := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, resp); err != nil {
			return nil, err
		}
		return resp, nil
	case "https":
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url, bytes.NewReader(q))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := d.dohClient().Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 65535))
	}
	return nil, fmt.Errorf("unknown upstream %q", u.raw)
}

var (
	dohOnce   sync.Once
	dohShared *http.Client
)

// dohClient keeps HTTPS connections to DoH servers open. Host names are
// resolved through the system resolvers (bootstrap), never through MPVPN.
func (d *Direct) dohClient() *http.Client {
	dohOnce.Do(func() {
		boot := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			sys := resolvConfServers("/etc/resolv.conf")
			if len(sys) == 0 {
				if gw, _ := DefaultRoute(); gw.IsValid() {
					sys = []string{net.JoinHostPort(gw.String(), "53")}
				}
			}
			if len(sys) == 0 {
				return nil, errors.New("no bootstrap resolver")
			}
			dl := net.Dialer{Control: markSocket}
			return dl.DialContext(ctx, network, sys[0])
		}}
		dl := &net.Dialer{Control: markSocket, Resolver: boot, Timeout: 5 * time.Second}
		dohShared = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			DialContext:         func(ctx context.Context, _, addr string) (net.Conn, error) { return dl.DialContext(ctx, "tcp4", addr) },
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        4,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 5 * time.Second,
		}}
	})
	return dohShared
}
