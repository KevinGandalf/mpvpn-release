package tray

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"os"
	"testing"

	"github.com/KevinGandalf/mpvpn-win/internal/app"
)

func TestLook(t *testing.T) {
	tun := func(states ...string) (out []app.TunnelStatus) {
		for _, s := range states {
			out = append(out, app.TunnelStatus{State: s})
		}
		return out
	}
	for _, x := range []struct {
		s    app.Status
		busy bool
		icon Icon
		text string
	}{
		{app.Status{}, false, Off, "Nicht verbunden"},
		{app.Status{}, true, Wait, "Einen Moment …"},
		{app.Status{Locked: true}, false, Bad, "Nicht verbunden, Internet gesperrt"},
		{app.Status{Connected: true, Online: true, KillOn: true, Tunnels: tun("up", "down", "up")}, false, Up, "Verbunden über 2 Tunnel"},
		{app.Status{Connected: true, Online: true, Tunnels: tun("up")}, false, Up, "Verbunden über 1 Tunnel, Kill-Switch aus"},
		{app.Status{Connected: true, Online: true, Tunnels: tun("starting", "down")}, false, Wait, "Warte auf die Tunnel"},
		{app.Status{Connected: true, Online: true, Tunnels: tun("down", "off")}, false, Bad, "Kein Tunnel antwortet, Internet gesperrt"},
		{app.Status{Connected: true, Tunnels: tun("down")}, false, Bad, "Keine Netzwerkverbindung"},
	} {
		if v := Look(x.s, x.busy); v.Icon != x.icon || v.Text != x.text {
			t.Errorf("%+v: %+v", x.s, v)
		}
	}
}

func TestICO(t *testing.T) {
	b, err := ICO(Logo, 16, 256)
	if err != nil {
		t.Fatal(err)
	}
	for i, size := range []int{16, 256} {
		e := b[6+16*i:]
		n, at := binary.LittleEndian.Uint32(e[8:]), binary.LittleEndian.Uint32(e[12:])
		img, err := png.Decode(bytes.NewReader(b[at : at+n]))
		if err != nil || img.Bounds().Dx() != size {
			t.Fatal(size, err)
		}
	}
	if f := os.Getenv("MPVPN_ICONS"); f != "" { // for a look
		for i := Off; i <= Logo; i++ {
			for _, s := range []int{16, 32, 128} {
				o, _ := os.Create(f + "/" + string(rune('a'+int(i))) + "-" + string(rune('0'+s/16)) + ".png")
				png.Encode(o, Draw(i, s))
				o.Close()
			}
		}
	}
}
