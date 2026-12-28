package hostcfg

import "os"

// OpenWrtService is the procd init script of the mpvpn package.
const OpenWrtService = "/etc/init.d/mpvpn"

var openWrtRelease = "/etc/openwrt_release"

// IsOpenWrt reports whether this is OpenWrt or a firmware based on it (GL.iNet).
func IsOpenWrt() bool {
	_, err := os.Stat(openWrtRelease)
	return err == nil
}
