package clients

import (
	"regexp"
	"strings"
)

// Kinds of devices (icons in the UI).
const (
	KindUnknown  = "unknown"
	KindPhone    = "phone"
	KindComputer = "computer"
	KindTV       = "tv"
	KindSpeaker  = "speaker"
	KindPrinter  = "printer"
	KindNAS      = "nas"
	KindIoT      = "iot"
	KindConsole  = "console"
	KindNetwork  = "network"
	KindServer   = "server"
)

var serviceKinds = []struct {
	svc, kind string
}{
	{"_ipp.", KindPrinter}, {"_ipps.", KindPrinter}, {"_printer.", KindPrinter}, {"_pdl-datastream.", KindPrinter}, {"_scanner.", KindPrinter},
	{"_googlecast.", KindTV}, {"_androidtvremote", KindTV}, {"_amzn-wplay.", KindTV}, {"_roku", KindTV},
	{"_sonos.", KindSpeaker}, {"_spotify-connect.", KindSpeaker},
	{"_hap.", KindIoT}, {"_homekit.", KindIoT}, {"_matter", KindIoT}, {"_hue.", KindIoT}, {"_shelly.", KindIoT}, {"_esphomelib.", KindIoT},
	{"_adisk.", KindNAS},
}

// weakServices are offered by many kinds of devices (a Mac is an AirPlay
// receiver too): used only when the name says nothing.
var weakServices = []struct {
	svc, kind string
}{
	{"_companion-link.", KindPhone}, {"_apple-mobdev2.", KindPhone},
	{"_airplay.", KindTV}, {"_raop.", KindSpeaker}, {"_afpovertcp.", KindNAS},
	{"_smb.", KindComputer}, {"_workstation.", KindComputer}, {"_ssh.", KindComputer}, {"_sftp-ssh.", KindComputer}, {"_rfb.", KindComputer},
}

var nameKinds = []struct {
	re   *regexp.Regexp
	kind string
}{
	{regexp.MustCompile(`iphone|ipad|android|galaxy|pixel|oneplus|xiaomi|redmi|huawei|honor|oppo|vivo|motorola|moto-|nokia|smartphone|phone`), KindPhone},
	{regexp.MustCompile(`playstation|ps[345]|xbox|nintendo|switch-console|steamdeck|steam-deck`), KindConsole},
	{regexp.MustCompile(`appletv|apple-tv|bravia|roku|fire-?tv|firestick|chromecast|android-?tv|webos|tizen|smart-?tv|shield|(^|-)tv(-|$)`), KindTV},
	{regexp.MustCompile(`sonos|homepod|echo|alexa|speaker|denon|bose|yamaha`), KindSpeaker},
	{regexp.MustCompile(`printer|epson|brother|canon|^hp[0-9a-f]{6}|laserjet|officejet|deskjet|kyocera|lexmark|xerox`), KindPrinter},
	{regexp.MustCompile(`nas|synology|diskstation|qnap|truenas|unraid|openmediavault`), KindNAS},
	{regexp.MustCompile(`esp[-_0-9]|tasmota|shelly|sonoff|tuya|hue|nest|ring-|wled|homeassistant|home-assistant|zigbee|tado|netatmo|camera|cam-|ipcam|doorbell|thermostat|plug|bulb`), KindIoT},
	{regexp.MustCompile(`fritz|router|unifi|ubnt|edgerouter|mikrotik|openwrt|access-?point|^ap-|switch|repeater|mesh|gateway|pfsense|opnsense`), KindNetwork},
	{regexp.MustCompile(`server|proxmox|pve|esxi|docker|kube|k8s|srv`), KindServer},
	{regexp.MustCompile(`macbook|imac|mac-?mini|mac-?pro|desktop-|laptop|notebook|thinkpad|surface|-pc$|^pc-|workstation|ubuntu|debian|fedora|arch|raspberrypi|raspberry`), KindComputer},
}

var vendorKinds = []struct {
	sub, kind string
}{
	{"raspberry pi", KindComputer}, {"espressif", KindIoT}, {"tuya", KindIoT}, {"shelly", KindIoT}, {"allterco", KindIoT},
	{"signify", KindIoT}, {"philips lighting", KindIoT}, {"nest labs", KindIoT}, {"ring", KindIoT}, {"ezviz", KindIoT}, {"hikvision", KindIoT}, {"reolink", KindIoT}, {"tado", KindIoT}, {"netatmo", KindIoT}, {"ecobee", KindIoT},
	{"synology", KindNAS}, {"qnap", KindNAS}, {"western digital", KindNAS},
	{"sony interactive", KindConsole}, {"nintendo", KindConsole}, {"valve", KindConsole},
	{"sonos", KindSpeaker}, {"bose", KindSpeaker},
	{"roku", KindTV}, {"tcl", KindTV}, {"vizio", KindTV}, {"hisense", KindTV},
	{"ubiquiti", KindNetwork}, {"avm", KindNetwork}, {"fritz!", KindNetwork}, {"tp-link", KindNetwork}, {"netgear", KindNetwork}, {"mikrotik", KindNetwork}, {"routerboard", KindNetwork}, {"cisco", KindNetwork}, {"juniper", KindNetwork}, {"aruba", KindNetwork}, {"zyxel", KindNetwork}, {"lancom", KindNetwork}, {"d-link", KindNetwork},
	{"brother", KindPrinter}, {"seiko epson", KindPrinter}, {"canon", KindPrinter}, {"kyocera", KindPrinter}, {"lexmark", KindPrinter}, {"xerox", KindPrinter},
	{"qemu/kvm", KindServer}, {"docker", KindServer}, {"xensource", KindServer}, {"vmware", KindServer}, {"red hat", KindServer}, {"proxmox", KindServer}, {"supermicro", KindServer},
	{"intel", KindComputer}, {"dell", KindComputer}, {"lenovo", KindComputer}, {"asustek", KindComputer}, {"micro-star", KindComputer}, {"gigabyte", KindComputer}, {"realtek", KindComputer},
	{"oneplus", KindPhone}, {"xiaomi", KindPhone}, {"huawei", KindPhone}, {"oppo", KindPhone}, {"vivo", KindPhone}, {"motorola", KindPhone}, {"fairphone", KindPhone},
	{"amazon", KindIoT}, {"google", KindIoT},
}

func svcKind(services []string, table []struct{ svc, kind string }) string {
	for _, s := range services {
		ls := strings.ToLower(s) + "."
		for _, k := range table {
			if strings.HasPrefix(ls, k.svc) {
				return k.kind
			}
		}
	}
	return ""
}

// Classify guesses the kind of device from what is known about it: mDNS
// services that only one kind offers (printer, Chromecast, HomeKit …), then
// the host name, then services many kinds offer (AirPlay, SMB, SSH), then
// the manufacturer. A randomised MAC without other hints is most likely a
// phone or tablet.
func Classify(hostname, vendor string, services []string, randomMAC bool) string {
	if k := svcKind(services, serviceKinds); k != "" {
		return k
	}
	if h := strings.ToLower(hostname); h != "" {
		for _, k := range nameKinds {
			if k.re.MatchString(h) {
				return k.kind
			}
		}
	}
	if k := svcKind(services, weakServices); k != "" {
		return k
	}
	if v := " " + strings.ToLower(vendor) + " "; v != "  " {
		for _, k := range vendorKinds {
			if strings.Contains(v, " "+k.sub+" ") {
				return k.kind
			}
		}
	}
	if randomMAC {
		return KindPhone
	}
	return KindUnknown
}
