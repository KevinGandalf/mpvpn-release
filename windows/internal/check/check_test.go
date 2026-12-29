package check

import (
	"net/netip"
	"testing"
)

const exe = `C:\Program Files\MPVPN Lite\mpvpn-lite.exe`

func rules(t *testing.T, ss ...string) (out []Rule) {
	for _, s := range ss {
		r, ok := ParseRule(s)
		if !ok {
			t.Fatalf("not parsed: %s", s)
		}
		out = append(out, r)
	}
	return out
}

func TestFirewall(t *testing.T) {
	const (
		out   = `v2.32|Action=Allow|Active=TRUE|Dir=Out|App=C:\program files\mpvpn lite\MPVPN-lite.exe|Name=MPVPN Lite|`
		in    = `v2.32|Action=Allow|Active=TRUE|Dir=In|Protocol=17|App=` + exe + `|Name=MPVPN Lite|`
		block = `v2.32|Action=Block|Active=TRUE|Dir=In|Profile=Public|App=` + exe + `|Name=mpvpn-lite.exe|`
		off   = `v2.32|Action=Block|Active=FALSE|Dir=In|App=` + exe + `|Name=alt|`
		other = `v2.32|Action=Block|Active=TRUE|Dir=Out|App=C:\x.exe|Name=x|`
	)
	on := []Profile{{Name: "private Netze", On: true}, {Name: "öffentliche Netze", On: true}}
	strict := []Profile{{Name: "öffentliche Netze", On: true, BlockOutbound: true}}
	for name, c := range map[string]struct {
		ps    []Profile
		rs    []Rule
		state string
		fix   bool
	}{
		"fine":         {on, rules(t, out, in, off, other), OK, false},
		"no rules":     {on, nil, Warn, true},
		"blocked":      {on, rules(t, out, in, block), Bad, true},
		"strict":       {strict, rules(t, in), Bad, true},
		"strict, rule": {strict, rules(t, in, out), OK, false},
		"off":          {[]Profile{{Name: "private Netze"}}, rules(t, in, out), Warn, false},
		"unreadable":   {nil, nil, Unknown, false},
	} {
		r := Firewall(c.ps, c.rs, exe)
		if r.State != c.state || (r.Fix != "") != c.fix {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if _, ok := ParseRule("quatsch"); ok {
		t.Error("parsed nonsense")
	}
}

func TestWebPort(t *testing.T) {
	if r := WebPort(netip.MustParseAddrPort("127.0.0.1:7878"), 7878, nil); r.State != OK {
		t.Errorf("%+v", r)
	}
	if r := WebPort(netip.MustParseAddrPort("0.0.0.0:7878"), 7878, nil); r.State != Bad {
		t.Errorf("%+v", r)
	}
}

func TestKillSwitch(t *testing.T) {
	for _, x := range []struct {
		connected, wanted, on, locked, line, got, known bool
		want                                            string
	}{
		{connected: true, wanted: true, on: true, line: true, known: true, want: OK},
		{connected: true, wanted: true, on: true, line: true, known: true, got: true, want: Bad},
		{connected: true, line: true, known: true, got: true, want: Warn},
		{connected: true, line: true, known: true, want: Warn},
		// silence proves nothing when the target does not answer at all
		{connected: true, wanted: true, on: true, known: true, want: Unknown},
		{connected: true, wanted: true, on: true, line: true, want: Unknown},
		{wanted: true, locked: true, want: Warn},
		{wanted: true, want: Unknown},
	} {
		if r := KillSwitch(x.connected, x.wanted, x.on, x.locked, x.line, x.got, x.known); r.State != x.want {
			t.Errorf("%+v: %s", x, r.State)
		}
	}
}
