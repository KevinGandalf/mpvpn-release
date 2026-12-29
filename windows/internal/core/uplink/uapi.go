package uplink

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/KevinGandalf/mpvpn-win/internal/core/wgquick"
)

const SocketMark = 0x6d7076

func NormalizeUAPI(uapi string) (string, error) {
	uapi = strings.ReplaceAll(uapi, "\r\n", "\n")
	uapi = strings.ReplaceAll(uapi, `\n`, "\n")
	if wgquick.Is(uapi) {
		q, err := wgquick.Parse(uapi)
		if err != nil {
			return "", err
		}
		uapi = q.UAPI
	}
	var out []string
	hasMark := false
	for _, line := range strings.Split(uapi, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			if trim != "" {
				out = append(out, trim)
			}
			continue
		}
		key, val, ok := strings.Cut(trim, "=")
		if !ok {
			out = append(out, trim)
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch key {
		case "private_key", "public_key", "preshared_key", "header_protection_key":
			if val == "" || strings.EqualFold(val, "PEER_PUBLIC_KEY") || strings.HasPrefix(val, "YOUR_") {
				return "", fmt.Errorf("uapi %s is empty or placeholder", key)
			}
			hx, err := keyToHex(val)
			if err != nil {
				return "", fmt.Errorf("%s: %w", key, err)
			}
			out = append(out, key+"="+hx)
		case "endpoint":
			ep, err := resolveEndpoint(val)
			if err != nil {
				return "", fmt.Errorf("endpoint %s: %w", val, err)
			}
			out = append(out, "endpoint="+ep)
		case "fwmark":
			hasMark = true
			out = append(out, key+"="+val)
		default:
			out = append(out, key+"="+val)
		}
	}
	body := strings.Join(out, "\n")
	if !hasMark {
		body = fmt.Sprintf("fwmark=%d\n%s", SocketMark, body)
	}
	return body, nil
}

func keyToHex(s string) (string, error) {
	s = strings.TrimSpace(s)
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return strings.ToLower(s), nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", fmt.Errorf("key must be 32-byte hex or base64")
	}
	if len(b) != 32 {
		return "", fmt.Errorf("key must be 32 bytes, got %d", len(b))
	}
	return hex.EncodeToString(b), nil
}

// resolveEndpoint turns a WireGuard endpoint into an IPv4 address and port.
// IPv6 is disabled on MPVPN hosts, so IPv6 endpoints cannot work: a literal
// IPv6 address or a hostname without an A record is an error.
func resolveEndpoint(ep string) (string, error) {
	host, port, err := splitEndpoint(ep)
	if err != nil {
		return "", err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.Is4() {
			return "", fmt.Errorf("%s is IPv6; IPv6 is disabled on MPVPN hosts, use the peer's IPv4 address", host)
		}
		return joinHostPort(ip.String(), port), nil
	}
	ips, err := lookupIPv4(host)
	if err != nil {
		return "", err
	}
	return joinHostPort(ips[0].String(), port), nil
}

// lookupIPv4 resolves host to its IPv4 addresses only.
var lookupIPv4 = func(host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := endpointResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s: no IPv4 address (IPv6 is disabled on MPVPN hosts): %v", host, err)
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out, nil
}

func splitEndpoint(ep string) (host, port string, err error) {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return "", "", fmt.Errorf("empty")
	}
	if strings.HasPrefix(ep, "[") {
		return net.SplitHostPort(ep)
	}
	host, port, err = net.SplitHostPort(ep)
	if err != nil {
		return "", "", err
	}
	return host, port, nil
}

func joinHostPort(host, port string) string {
	if strings.Contains(host, ":") {
		return net.JoinHostPort(host, port)
	}
	return host + ":" + port
}

func EnsureFwmark(uapi string) string {
	for _, line := range strings.Split(uapi, "\n") {
		if strings.HasPrefix(strings.TrimSpace(strings.ToLower(line)), "fwmark=") {
			return uapi
		}
	}
	return fmt.Sprintf("fwmark=%d\n%s", SocketMark, strings.TrimSpace(uapi))
}

func PortOf(ep string) int {
	_, p, err := splitEndpoint(ep)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}
