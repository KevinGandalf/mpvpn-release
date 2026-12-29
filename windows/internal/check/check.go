// Package check looks at the PC for things that stop MPVPN Lite or that leave
// a gap: the Windows firewall, the port of the web interface, DNS.
package check

import (
	"net"
	"net/netip"
	"strings"
	"time"
)

// States of a check.
const (
	OK      = "ok"
	Warn    = "warn"
	Bad     = "bad"
	Unknown = "unknown"
)

// Result is one line on the page.
type Result struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	State string `json:"state"`
	Text  string `json:"text"`
	Fix   string `json:"fix,omitempty"` // "firewall": the page offers a repair button
}

// Profile is one profile of the Windows firewall.
type Profile struct {
	Name          string
	On            bool
	BlockOutbound bool // outbound connections need an allow rule
}

// Rule is a firewall rule as Windows stores it in the registry.
type Rule struct {
	Allow, Active, Out, HasApp bool
	App, Protocol, Name        string
	Limited                    bool // only for some addresses, ports or profiles
}

// ParseRule reads "v2.31|Action=Allow|Active=TRUE|Dir=Out|App=C:\…|Name=…|".
func ParseRule(s string) (r Rule, ok bool) {
	parts := strings.Split(s, "|")
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "v") {
		return r, false
	}
	for _, p := range parts[1:] {
		k, v, found := strings.Cut(p, "=")
		if !found {
			continue
		}
		switch strings.ToLower(k) {
		case "action":
			r.Allow = strings.EqualFold(v, "allow")
		case "active":
			r.Active = strings.EqualFold(v, "true")
		case "dir":
			r.Out = strings.EqualFold(v, "out")
		case "app":
			r.App, r.HasApp = v, true
		case "protocol":
			r.Protocol = v
		case "name":
			r.Name = v
		case "profile", "lport", "rport", "la4", "ra4", "la6", "ra6", "lport2_10", "rport2_10", "if", "iftype", "svc":
			r.Limited = true
		}
	}
	return r, true
}

// Firewall judges profiles and rules for the program exe.
func Firewall(profiles []Profile, rules []Rule, exe string) Result {
	r := Result{ID: "firewall", Title: "Windows-Firewall"}
	var on, off []string
	block := false
	for _, p := range profiles {
		if !p.On {
			off = append(off, p.Name)
			continue
		}
		on = append(on, p.Name)
		block = block || p.BlockOutbound
	}
	var in, out bool
	for _, x := range rules {
		if !x.Active || !strings.EqualFold(x.App, exe) {
			continue
		}
		if !x.Allow {
			r.State, r.Fix = Bad, "firewall"
			r.Text = "Eine Regel der Windows-Firewall blockiert MPVPN Lite: „" + x.Name + "“. Tunnel können dadurch ausfallen."
			return r
		}
		if x.Limited {
			continue
		}
		if x.Out {
			out = true
		} else {
			in = true
		}
	}
	switch {
	case len(profiles) == 0:
		r.State, r.Text = Unknown, "Die Einstellungen der Windows-Firewall ließen sich nicht lesen. Vielleicht ist eine andere Firewall aktiv."
	case block && !out:
		r.State, r.Fix = Bad, "firewall"
		r.Text = "Die Windows-Firewall blockiert ausgehende Verbindungen, und für MPVPN Lite fehlt eine Ausnahme. Die Tunnel kommen so nicht zustande."
	case len(on) == 0:
		r.State, r.Text = Warn, "Die Windows-Firewall ist ausgeschaltet. MPVPN Lite läuft, aber der PC ist im Heimnetz ungeschützt."
	case !in || !out:
		r.State, r.Fix = Warn, "firewall"
		r.Text = "Die Firewall ist an, aber die Regeln für MPVPN Lite fehlen. Windows kann dadurch beim Verbinden nachfragen."
	case len(off) > 0:
		r.State, r.Text = Warn, "Die Regeln für MPVPN Lite sind da. Die Firewall ist aber ausgeschaltet für: "+strings.Join(off, ", ")+"."
	default:
		r.State, r.Text = OK, "Die Firewall ist an und lässt MPVPN Lite durch."
	}
	return r
}

// WebPort checks that the web interface answers on this PC only.
func WebPort(listen netip.AddrPort, wanted int, lan []netip.Addr) Result {
	r := Result{ID: "webport", Title: "Webinterface", State: OK}
	if !listen.Addr().IsLoopback() {
		r.State, r.Text = Bad, "Das Webinterface lauscht auf "+listen.String()+" und ist damit im Netzwerk erreichbar."
		return r
	}
	for _, a := range lan {
		c, err := net.DialTimeout("tcp", netip.AddrPortFrom(a, listen.Port()).String(), time.Second)
		if err != nil {
			continue
		}
		c.Close()
		r.State = Warn
		r.Text = "Unter " + netip.AddrPortFrom(a, listen.Port()).String() + " antwortet ein anderes Programm oder eine Weiterleitung auf dem Port des Webinterfaces. Von MPVPN Lite kommt das nicht."
		return r
	}
	r.Text = "Nur auf diesem PC erreichbar (" + listen.String() + "). In der Windows-Firewall muss dafür kein Port offen sein."
	if int(listen.Port()) != wanted {
		r.Text += " Der übliche Port war belegt, deshalb dieser."
	}
	return r
}

// KillSwitch judges whether another program gets past the tunnels. got and
// known come from Bypass; line says that the target answers without tunnels,
// otherwise silence proves nothing.
func KillSwitch(connected, wanted, on, locked, line, got, known bool) Result {
	r := Result{ID: "kill", Title: "Kill-Switch"}
	switch {
	case !connected && locked:
		r.State, r.Text = Warn, "Das Internet ist gerade gesperrt. „Verbinden“ oder „Internet freigeben“ beendet das."
	case !connected && wanted:
		r.State, r.Text = Unknown, "Eingeschaltet. Wird geprüft, sobald MPVPN Lite verbunden ist."
	case !connected:
		r.State, r.Text = Warn, "Der Kill-Switch ist ausgeschaltet."
	case got && on:
		r.State, r.Text = Bad, "Der Kill-Switch ist an, aber ein anderes Programm kam trotzdem am Tunnel vorbei ins Internet."
	case got:
		r.State, r.Text = Warn, "Der Kill-Switch ist ausgeschaltet. Ein anderes Programm kam im Versuch am Tunnel vorbei ins Internet."
	case !on:
		r.State, r.Text = Warn, "Der Kill-Switch ist nicht aktiv. Stürzt MPVPN Lite ab, geht der PC direkt ins Internet."
	case !known || !line:
		r.State, r.Text = Unknown, "Der Kill-Switch ist an. Ob er dichthält, ließ sich nicht prüfen."
	default:
		r.State, r.Text = OK, "Der Kill-Switch ist an. Ein anderes Programm kam im Versuch nicht am Tunnel vorbei."
	}
	return r
}
