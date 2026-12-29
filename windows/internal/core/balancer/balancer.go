package balancer

import "github.com/KevinGandalf/mpvpn-win/internal/core/uplink"

type Strategy interface {
	Pick(up []uplink.Uplink, f uplink.FlowKey) uplink.Uplink
}

func Healthy(up []uplink.Uplink) []uplink.Uplink {
	out := make([]uplink.Uplink, 0, len(up))
	for _, u := range up {
		if u.Healthy() {
			out = append(out, u)
		}
	}
	return out
}

func FindByName(up []uplink.Uplink, name string) uplink.Uplink {
	for _, u := range up {
		if u.Name() == name && u.Healthy() {
			return u
		}
	}
	return nil
}
