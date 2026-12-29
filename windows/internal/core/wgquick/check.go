package wgquick

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Check levels.
const (
	LevelFixed = "fixed" // corrected automatically (Report.Clean holds the corrected text)
	LevelError = "error" // the file cannot be used like this
	LevelWarn  = "warn"  // usable, but probably not what was meant
	LevelInfo  = "info"  // for information (e.g. ignored settings)
)

// Issue is one finding of Check, in English and German, with a suggestion.
type Issue struct {
	Level  string `json:"level"`
	Line   int    `json:"line,omitempty"` // 1-based line in Report.Clean, 0 = whole file
	EN     string `json:"en"`
	DE     string `json:"de"`
	HintEN string `json:"hint_en,omitempty"`
	HintDE string `json:"hint_de,omitempty"`
}

// Report is the result of Check.
type Report struct {
	Kind     string   `json:"kind"` // wg-quick, uapi, unknown, empty
	OK       bool     `json:"ok"`   // no LevelError issue
	Clean    string   `json:"clean"`
	Changed  bool     `json:"changed"` // Clean differs from the input
	LocalIP  string   `json:"local_ip,omitempty"`
	Endpoint string   `json:"endpoint,omitempty"`
	DNS      []string `json:"dns,omitempty"`
	Peers    int      `json:"peers"`
	Amnezia  bool     `json:"amneziawg,omitempty"`
	Issues   []Issue  `json:"issues"`
}

func (r *Report) add(level string, line int, en, de, hintEN, hintDE string) {
	r.Issues = append(r.Issues, Issue{Level: level, Line: line, EN: en, DE: de, HintEN: hintEN, HintDE: hintDE})
	if level == LevelError {
		r.OK = false
	}
}

var (
	ifaceKeys = map[string]bool{"privatekey": true, "address": true, "dns": true, "mtu": true, "listenport": true,
		"table": true, "fwmark": true, "saveconfig": true, "preup": true, "postup": true, "predown": true, "postdown": true}
	peerKeys = map[string]bool{"publickey": true, "presharedkey": true, "allowedips": true, "endpoint": true,
		"persistentkeepalive": true}
	ignoredIface = map[string]bool{"mtu": true, "table": true, "fwmark": true, "saveconfig": true,
		"preup": true, "postup": true, "predown": true, "postdown": true}
)

// keyOK reports whether s is a WireGuard key (base64 of 32 bytes).
func keyOK(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

// Check examines a pasted or uploaded WireGuard configuration (wg-quick or
// UAPI), repairs what can be repaired without guessing (line separators,
// Unicode spaces, invisible characters, lines wrapped by a phone or mail
// program) and lists every problem with a suggestion. Clean is the repaired
// text; it is what should be stored.
func Check(conf string) Report {
	r := Report{OK: true, Kind: "unknown", Issues: []Issue{}}
	clean := normalizeReport(conf, &r)
	clean, joined := joinWrapped(clean)
	for _, ln := range joined {
		r.add(LevelFixed, ln, "a line broken by the copy was joined to the line above",
			"eine beim Kopieren umbrochene Zeile wurde mit der Zeile darüber zusammengefügt", "", "")
	}
	clean = strings.TrimSpace(clean) + "\n"
	if strings.TrimSpace(clean) == "" {
		r.Kind, r.Clean = "empty", ""
		r.add(LevelError, 0, "the configuration is empty", "die Konfiguration ist leer",
			"paste the provider's WireGuard file, from [Interface] to the end",
			"die WireGuard-Datei des Anbieters vollständig einfügen, von [Interface] bis zum Ende")
		return r
	}
	r.Clean = clean
	r.Changed = strings.TrimSpace(clean) != strings.TrimSpace(conf)

	if !Is(clean) {
		low := strings.ToLower(clean)
		if strings.Contains(low, "private_key=") || strings.Contains(low, "public_key=") {
			r.Kind = "uapi"
			r.add(LevelInfo, 0, "UAPI text (key=value) – checked when the uplink starts",
				"UAPI-Text (key=value) – wird beim Start des Uplinks geprüft",
				"the provider's wg-quick file ([Interface]/[Peer]) is easier and fills in local_ip",
				"einfacher ist die wg-quick-Datei des Anbieters ([Interface]/[Peer]); sie füllt local_ip automatisch")
			return r
		}
		r.add(LevelError, 0, "no WireGuard configuration found: [Interface] and [Peer] are missing",
			"keine WireGuard-Konfiguration erkannt: [Interface] und [Peer] fehlen",
			"copy the whole file, including the lines [Interface] and [Peer]",
			"die ganze Datei kopieren, mit den Zeilen [Interface] und [Peer]")
		return r
	}
	r.Kind = "wg-quick"
	checkSections(clean, &r)
	if r.OK {
		if f, err := Parse(clean); err != nil {
			r.add(LevelError, 0, err.Error(), "Die Datei lässt sich nicht lesen: "+strings.TrimPrefix(err.Error(), "wg-quick: "), "", "")
		} else {
			r.Amnezia = f.AmneziaWG
			if f.LocalIP.IsValid() {
				r.LocalIP = f.LocalIP.String()
			}
			for _, d := range f.DNS {
				r.DNS = append(r.DNS, d.String())
			}
			for _, k := range f.AWGIgnored {
				r.add(LevelInfo, 0, "AmneziaWG 1.5 setting "+k+" is not used by the current protocol",
					"AmneziaWG-1.5-Einstellung "+k+" wird vom aktuellen Protokoll nicht mehr verwendet", "", "")
			}
		}
	}
	return r
}

// normalizeReport is Normalize with an issue per kind of repair.
func normalizeReport(conf string, r *Report) string {
	var cr, sep, space, invisible, fullwidth int
	for _, c := range conf {
		switch {
		case c == '\r':
			cr++
		case c == 0x2028 || c == 0x2029 || c == 0x85:
			sep++
		case c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200A) || c == 0x202F || c == 0x205F || c == 0x3000:
			space++
		case c == 0xFEFF || c == 0x200B || c == 0x200C || c == 0x200D || c == 0x2060 || c == 0xAD:
			invisible++
		case c == 0xFF1D:
			fullwidth++
		}
	}
	if sep > 0 || cr > 0 {
		r.add(LevelFixed, 0,
			fmt.Sprintf("%d line breaks in a foreign format (iPhone/iPad/Mac copy, Windows) converted", sep+cr),
			fmt.Sprintf("%d Zeilenumbrüche in fremdem Format (Kopie von iPhone/iPad/Mac, Windows) umgewandelt", sep+cr), "", "")
	}
	if space > 0 {
		r.add(LevelFixed, 0, fmt.Sprintf("%d special spaces (e.g. non-breaking) replaced", space),
			fmt.Sprintf("%d Sonder-Leerzeichen (z. B. geschützte) ersetzt", space), "", "")
	}
	if invisible > 0 {
		r.add(LevelFixed, 0, fmt.Sprintf("%d invisible characters removed", invisible),
			fmt.Sprintf("%d unsichtbare Zeichen entfernt", invisible), "", "")
	}
	if fullwidth > 0 {
		r.add(LevelFixed, 0, "full-width '＝' replaced by '='", "breites '＝' durch '=' ersetzt", "", "")
	}
	return Normalize(conf)
}

// joinWrapped joins lines a phone, mail or notes program broke: a line
// without '=' that follows "Key =" with an empty value, or follows a value
// ending in ','. Returns the 1-based numbers (in the result) of joined lines.
func joinWrapped(s string) (string, []int) {
	lines := strings.Split(s, "\n")
	var out []string
	var joined []int
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if len(out) > 0 && t != "" && (!strings.Contains(t, "=") || keyOK(t)) && !strings.HasPrefix(t, "[") && !strings.HasPrefix(t, "#") {
			prev := strings.TrimSpace(out[len(out)-1])
			if k, v, ok := strings.Cut(prev, "="); ok && !strings.HasPrefix(prev, "#") && strings.TrimSpace(k) != "" {
				v = strings.TrimSpace(v)
				if v == "" || strings.HasSuffix(v, ",") {
					sepr := " "
					if strings.HasSuffix(v, ",") {
						sepr = ""
					}
					out[len(out)-1] = strings.TrimRight(out[len(out)-1], " \t") + sepr + t
					if v == "" {
						out[len(out)-1] = strings.TrimSpace(k) + " = " + t
					}
					joined = append(joined, len(out))
					continue
				}
			}
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n"), joined
}

type kv struct {
	key, val, name string // key lower case, name as written
	line           int
}

func checkSections(clean string, r *Report) {
	type section struct {
		name string
		line int
		keys []kv
	}
	var secs []section
	for i, raw := range strings.Split(clean, "\n") {
		n := i + 1
		line := strings.TrimSpace(raw)
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = strings.TrimSpace(line[:j])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			secs = append(secs, section{name: strings.ToLower(line), line: n})
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			r.add(LevelError, n, fmt.Sprintf("line %d has no '=': %q", n, short(line)),
				fmt.Sprintf("Zeile %d hat kein '=': %q", n, short(line)),
				"remove the line or complete it as Key = Value", "die Zeile löschen oder als Schlüssel = Wert ergänzen")
			continue
		}
		if len(secs) == 0 {
			r.add(LevelError, n, fmt.Sprintf("line %d stands before [Interface]", n),
				fmt.Sprintf("Zeile %d steht vor [Interface]", n), "the file starts with [Interface]", "die Datei beginnt mit [Interface]")
			continue
		}
		secs[len(secs)-1].keys = append(secs[len(secs)-1].keys, kv{strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v), strings.TrimSpace(k), n})
	}

	ifaces, peers := 0, 0
	for _, s := range secs {
		seen := map[string]int{}
		get := func(key string) (kv, bool) {
			for _, e := range s.keys {
				if e.key == key {
					return e, true
				}
			}
			return kv{}, false
		}
		for _, e := range s.keys {
			if prev, dup := seen[e.key]; dup && e.key != "allowedips" && e.key != "address" && e.key != "dns" {
				r.add(LevelWarn, e.line, fmt.Sprintf("line %d repeats %s from line %d", e.line, e.name, prev),
					fmt.Sprintf("Zeile %d wiederholt %s aus Zeile %d", e.line, e.name, prev),
					"keep only one of them", "nur einen der beiden Einträge behalten")
			}
			seen[e.key] = e.line
		}
		switch s.name {
		case "[interface]":
			ifaces++
			if ifaces > 1 {
				r.add(LevelError, s.line, "more than one [Interface]", "mehr als ein [Interface]",
					"one uplink = one file; paste the second file as a further uplink (+ Uplink)",
					"ein Uplink = eine Datei; die zweite Datei als weiteren Uplink einfügen (+ Uplink)")
			}
			for _, e := range s.keys {
				switch {
				case peerKeys[e.key]:
					r.add(LevelError, e.line, fmt.Sprintf("line %d: %s belongs in [Peer], not in [Interface]", e.line, e.name),
						fmt.Sprintf("Zeile %d: %s gehört in [Peer], nicht in [Interface]", e.line, e.name),
						"move the line below [Peer]", "die Zeile unter [Peer] verschieben")
				case ignoredIface[e.key]:
					r.add(LevelInfo, e.line, fmt.Sprintf("%s is a host setting and is ignored – MPVPN sets MTU and routing itself", e.name),
						fmt.Sprintf("%s ist eine Host-Einstellung und wird ignoriert – MPVPN setzt MTU und Routing selbst", e.name), "", "")
				case !ifaceKeys[e.key] && awgKeys[e.key] == "" && !awg15Only[e.key]:
					r.add(LevelWarn, e.line, fmt.Sprintf("line %d: unknown setting %s is ignored", e.line, e.name),
						fmt.Sprintf("Zeile %d: unbekannte Einstellung %s wird ignoriert", e.line, e.name),
						"check the spelling", "Schreibweise prüfen")
				}
			}
			if pk, ok := get("privatekey"); !ok || pk.val == "" {
				line := s.line
				if ok {
					line = pk.line
				}
				r.add(LevelError, line, "PrivateKey is missing or empty", "PrivateKey fehlt oder ist leer",
					"insert the private key from the original file (it is often removed when a file is shared), or press \"Generate keys\" and register the new public key with the provider",
					"den privaten Schlüssel aus der Originaldatei einsetzen (beim Teilen wird er oft entfernt) – oder „Schlüssel erzeugen“ drücken und den neuen öffentlichen Schlüssel beim Anbieter hinterlegen")
			} else if !keyOK(pk.val) {
				r.add(LevelError, pk.line, "PrivateKey is not a valid WireGuard key (44 characters, ending in '=')",
					"PrivateKey ist kein gültiger WireGuard-Schlüssel (44 Zeichen, endet auf '=')",
					"copy the key again in full; it was probably cut off", "den Schlüssel noch einmal vollständig kopieren – er wurde vermutlich abgeschnitten")
			}
			addr, ok := get("address")
			if !ok || addr.val == "" {
				line := s.line
				if ok {
					line = addr.line
				}
				r.add(LevelError, line, "Address is missing – MPVPN needs the IPv4 address the provider assigned to this key",
					"Address fehlt – MPVPN braucht die IPv4-Adresse, die der Anbieter zu diesem Schlüssel vergeben hat",
					"add a line like \"Address = 10.x.x.x/32\" from the provider's file, or enter the address in local_ip",
					"eine Zeile wie „Address = 10.x.x.x/32“ aus der Datei des Anbieters ergänzen oder die Adresse ins Feld local_ip eintragen")
			} else {
				v4 := false
				for _, a := range splitList(addr.val) {
					p, err := netip.ParsePrefix(a)
					if err != nil {
						ip, err2 := netip.ParseAddr(a)
						if err2 != nil {
							r.add(LevelError, addr.line, fmt.Sprintf("Address %q is not an IP address", a),
								fmt.Sprintf("Address %q ist keine IP-Adresse", a),
								"format: Address = 10.64.1.2/32 (several separated by commas)",
								"Format: Address = 10.64.1.2/32 (mehrere durch Komma getrennt)")
							continue
						}
						p = netip.PrefixFrom(ip, ip.BitLen())
					}
					if p.Addr().Unmap().Is4() {
						v4 = true
					} else {
						r.add(LevelInfo, addr.line, "IPv6 address "+a+" is ignored (IPv6 is off on MPVPN boxes)",
							"IPv6-Adresse "+a+" wird ignoriert (IPv6 ist auf MPVPN-Boxen aus)", "", "")
					}
				}
				if !v4 {
					r.add(LevelError, addr.line, "Address has no IPv4 address", "Address enthält keine IPv4-Adresse",
						"download the file again with IPv4 enabled, or enter the IPv4 address in local_ip",
						"die Datei mit IPv4 neu herunterladen oder die IPv4-Adresse ins Feld local_ip eintragen")
				}
			}
			if d, ok := get("dns"); ok {
				for _, a := range splitList(d.val) {
					if ip, err := netip.ParseAddr(a); err != nil || !ip.Unmap().Is4() {
						r.add(LevelInfo, d.line, "DNS entry "+a+" is ignored (only IPv4 resolvers are used)",
							"DNS-Eintrag "+a+" wird ignoriert (nur IPv4-Resolver werden verwendet)", "", "")
					}
				}
			}
		case "[peer]":
			peers++
			for _, e := range s.keys {
				switch {
				case ifaceKeys[e.key]:
					r.add(LevelError, e.line, fmt.Sprintf("line %d: %s belongs in [Interface], not in [Peer]", e.line, e.name),
						fmt.Sprintf("Zeile %d: %s gehört in [Interface], nicht in [Peer]", e.line, e.name),
						"move the line below [Interface]", "die Zeile unter [Interface] verschieben")
				case !peerKeys[e.key]:
					r.add(LevelWarn, e.line, fmt.Sprintf("line %d: unknown setting %s is ignored", e.line, e.name),
						fmt.Sprintf("Zeile %d: unbekannte Einstellung %s wird ignoriert", e.line, e.name),
						"check the spelling", "Schreibweise prüfen")
				}
			}
			if pk, ok := get("publickey"); !ok || pk.val == "" {
				line := s.line
				if ok {
					line = pk.line
				}
				r.add(LevelError, line, "PublicKey of the server is missing or empty", "PublicKey des Servers fehlt oder ist leer",
					"insert the server's public key from the original file", "den öffentlichen Schlüssel des Servers aus der Originaldatei einsetzen")
			} else if !keyOK(pk.val) {
				r.add(LevelError, pk.line, "PublicKey is not a valid WireGuard key (44 characters, ending in '=')",
					"PublicKey ist kein gültiger WireGuard-Schlüssel (44 Zeichen, endet auf '=')",
					"copy the key again in full", "den Schlüssel noch einmal vollständig kopieren")
			}
			if psk, ok := get("presharedkey"); ok && psk.val != "" && !keyOK(psk.val) {
				r.add(LevelError, psk.line, "PresharedKey is not a valid WireGuard key", "PresharedKey ist kein gültiger WireGuard-Schlüssel",
					"copy it again in full or remove the line if the provider uses none",
					"vollständig neu kopieren oder die Zeile löschen, wenn der Anbieter keinen verwendet")
			}
			if ep, ok := get("endpoint"); !ok || ep.val == "" {
				line := s.line
				if ok {
					line = ep.line
				}
				r.add(LevelError, line, "Endpoint (server address:port) is missing", "Endpoint (Server-Adresse:Port) fehlt",
					"add a line like \"Endpoint = 185.1.2.3:51820\" from the provider's file",
					"eine Zeile wie „Endpoint = 185.1.2.3:51820“ aus der Datei des Anbieters ergänzen")
			} else {
				host, port, err := net.SplitHostPort(ep.val)
				pn, perr := strconv.Atoi(port)
				switch {
				case err != nil || perr != nil || pn < 1 || pn > 65535:
					r.add(LevelError, ep.line, fmt.Sprintf("Endpoint %q is not address:port", ep.val),
						fmt.Sprintf("Endpoint %q ist nicht Adresse:Port", ep.val),
						"format: Endpoint = 185.1.2.3:51820", "Format: Endpoint = 185.1.2.3:51820")
				default:
					if ip, err := netip.ParseAddr(host); err == nil && !ip.Unmap().Is4() {
						r.add(LevelError, ep.line, "Endpoint is an IPv6 address – IPv6 is off on MPVPN boxes",
							"Endpoint ist eine IPv6-Adresse – IPv6 ist auf MPVPN-Boxen aus",
							"download the file with an IPv4 server address", "die Datei mit IPv4-Server-Adresse herunterladen")
					} else if err != nil {
						r.add(LevelInfo, ep.line, "Endpoint is a host name; it is resolved when the uplink starts",
							"Endpoint ist ein Hostname; er wird beim Start des Uplinks aufgelöst", "", "")
					}
					if r.Endpoint == "" {
						r.Endpoint = ep.val
					}
				}
			}
			if a, ok := get("allowedips"); !ok || a.val == "" {
				r.add(LevelError, s.line, "AllowedIPs is missing", "AllowedIPs fehlt",
					"for a VPN uplink: AllowedIPs = 0.0.0.0/0", "für einen VPN-Uplink: AllowedIPs = 0.0.0.0/0")
			} else {
				v4 := false
				for _, x := range splitList(a.val) {
					p, err := netip.ParsePrefix(x)
					if err != nil {
						r.add(LevelError, a.line, fmt.Sprintf("AllowedIPs %q is not a network", x),
							fmt.Sprintf("AllowedIPs %q ist kein Netz", x), "format: 0.0.0.0/0", "Format: 0.0.0.0/0")
						continue
					}
					if p.Addr().Unmap().Is4() {
						v4 = true
					}
				}
				if !v4 {
					r.add(LevelError, a.line, "AllowedIPs has no IPv4 network", "AllowedIPs enthält kein IPv4-Netz",
						"for a VPN uplink: AllowedIPs = 0.0.0.0/0", "für einen VPN-Uplink: AllowedIPs = 0.0.0.0/0")
				} else if !strings.Contains(a.val, "0.0.0.0/0") {
					r.add(LevelWarn, a.line, "AllowedIPs does not contain 0.0.0.0/0 – only these networks can go through this uplink",
						"AllowedIPs enthält nicht 0.0.0.0/0 – über diesen Uplink kann nur in diese Netze geroutet werden",
						"for a full VPN uplink: AllowedIPs = 0.0.0.0/0", "für einen vollen VPN-Uplink: AllowedIPs = 0.0.0.0/0")
				}
			}
		case "[obfuscation]", "[rotation]", "[transport]":
		default:
			r.add(LevelError, s.line, "unknown section "+s.name, "unbekannter Abschnitt "+s.name,
				"allowed: [Interface], [Peer] (and the MPVPN sections [Obfuscation], [Rotation], [Transport])",
				"erlaubt sind [Interface], [Peer] (und die MPVPN-Abschnitte [Obfuscation], [Rotation], [Transport])")
		}
	}
	if ifaces == 0 {
		r.add(LevelError, 0, "[Interface] is missing", "[Interface] fehlt", "copy the whole file", "die ganze Datei kopieren")
	}
	if peers == 0 {
		r.add(LevelError, 0, "[Peer] is missing", "[Peer] fehlt", "copy the whole file, including the [Peer] part",
			"die ganze Datei kopieren, auch den Teil ab [Peer]")
	}
	r.Peers = peers
}

// Repair returns the text to store for a pasted configuration: for a
// wg-quick file the repaired text of Check (line breaks, special characters,
// wrapped lines), otherwise Normalize.
func Repair(conf string) string {
	n := Normalize(conf)
	if !Is(n) {
		return n
	}
	return Check(conf).Clean
}

func short(s string) string {
	if len([]rune(s)) > 40 {
		return string([]rune(s)[:40]) + "…"
	}
	return s
}
