package clients

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strings"
	"sync"
)

// oui.txt.gz: the IEEE MA-L registry, "AABBCC<TAB>vendor" (scripts/gen-oui.py).
//
//go:embed oui.txt.gz
var ouiGz []byte

var (
	ouiOnce sync.Once
	ouiMap  map[string]string
)

func loadOUI() {
	ouiMap = map[string]string{}
	zr, err := gzip.NewReader(bytes.NewReader(ouiGz))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "\t")
		if ok {
			ouiMap[k] = v
		}
	}
}

// virtualPrefixes are locally administered prefixes that hypervisors and
// container runtimes use by default: not a private (random) phone address.
var virtualPrefixes = map[string]string{
	"525400": "QEMU/KVM (virtual machine)",
	"0242":   "Docker (container)",
}

// Virtual reports the virtualisation behind a well-known locally
// administered prefix ("" = none).
func Virtual(mac string) string {
	h := strings.ToUpper(strings.NewReplacer(":", "", "-", "", ".", "").Replace(mac))
	for p, v := range virtualPrefixes {
		if strings.HasPrefix(h, p) {
			return v
		}
	}
	return ""
}

// Vendor returns the manufacturer registered for mac's prefix: the longest
// match of the IEEE MA-S (36 bit), MA-M (28 bit) and MA-L (24 bit) blocks;
// "" for unknown and for randomised addresses.
func Vendor(mac string) string {
	h := strings.ToUpper(strings.NewReplacer(":", "", "-", "", ".", "").Replace(mac))
	if v := Virtual(mac); v != "" {
		return v
	}
	if len(h) < 6 || RandomMAC(mac) {
		return ""
	}
	ouiOnce.Do(loadOUI)
	for _, n := range []int{9, 7, 6} {
		if len(h) >= n {
			if v, ok := ouiMap[h[:n]]; ok {
				return v
			}
		}
	}
	return ""
}

// RandomMAC reports a locally administered address – what phones and
// laptops use as "private Wi-Fi address" (not the hypervisors' prefixes).
func RandomMAC(mac string) bool {
	h := strings.NewReplacer(":", "", "-", "", ".", "").Replace(mac)
	if len(h) < 2 || Virtual(mac) != "" {
		return false
	}
	var b byte
	for _, c := range strings.ToLower(h[:2]) {
		b <<= 4
		switch {
		case c >= '0' && c <= '9':
			b |= byte(c - '0')
		case c >= 'a' && c <= 'f':
			b |= byte(c-'a') + 10
		default:
			return false
		}
	}
	return b&0x02 != 0 && b&0x01 == 0
}
