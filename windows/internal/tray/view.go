package tray

import (
	"fmt"

	"github.com/KevinGandalf/mpvpn-win/internal/app"
)

// View is what the symbol shows.
type View struct {
	Icon      Icon
	Text      string
	Connected bool
	Locked    bool
}

// Look turns the program's state into a View. busy: a click on "Verbinden" or
// "Trennen" is still being worked on.
func Look(s app.Status, busy bool) View {
	v := View{Connected: s.Connected, Locked: s.Locked}
	up, starting := 0, 0
	for _, t := range s.Tunnels {
		switch t.State {
		case "up":
			up++
		case "starting":
			starting++
		}
	}
	switch {
	case busy:
		v.Icon, v.Text = Wait, "Einen Moment …"
	case s.Locked:
		v.Icon, v.Text = Bad, "Nicht verbunden, Internet gesperrt"
	case !s.Connected:
		v.Icon, v.Text = Off, "Nicht verbunden"
	case up > 0:
		v.Icon, v.Text = Up, fmt.Sprintf("Verbunden über %d Tunnel", up)
		if !s.KillOn {
			v.Text += ", Kill-Switch aus"
		}
	case !s.Online:
		v.Icon, v.Text = Bad, "Keine Netzwerkverbindung"
	case starting > 0:
		v.Icon, v.Text = Wait, "Warte auf die Tunnel"
	default:
		v.Icon, v.Text = Bad, "Kein Tunnel antwortet, Internet gesperrt"
	}
	return v
}
