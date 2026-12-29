package webproxy

import (
	"fmt"
	"strconv"
	"strings"
)

// pacFile is the proxy configuration for browsers and systems (WPAD): local
// names and addresses directly, everything else through the proxy. There is
// deliberately no "; DIRECT" at the end: a device whose gateway is not MPVPN
// would otherwise go past the VPN whenever the proxy does not answer.
func pacFile(addr string, domains []string) string {
	var b strings.Builder
	b.WriteString("function FindProxyForURL(url, host) {\n\thost = host.toLowerCase();\n\tif (isPlainHostName(host) || host == \"127.0.0.1\" || host == \"[::1]\"")
	seen := map[string]bool{}
	for _, d := range append([]string{"local", "localhost"}, domains...) {
		d = strings.Trim(strings.ToLower(d), ".")
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		fmt.Fprintf(&b, " ||\n\t\tdnsDomainIs(host, %s)", strconv.QuoteToASCII("."+d))
	}
	b.WriteString(") return \"DIRECT\";\n")
	b.WriteString("\tif (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host) && (/^(10|127)\\./.test(host) || /^192\\.168\\./.test(host) ||\n" +
		"\t\t/^169\\.254\\./.test(host) || /^100\\.(6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\./.test(host) || /^172\\.(1[6-9]|2\\d|3[01])\\./.test(host))) return \"DIRECT\";\n")
	fmt.Fprintf(&b, "\treturn %s;\n}\n", strconv.QuoteToASCII("PROXY "+addr))
	return b.String()
}
