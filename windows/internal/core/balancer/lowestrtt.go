package balancer

import "github.com/KevinGandalf/mpvpn-win/internal/core/uplink"

type LowestRTT struct{}

func NewLowestRTT() *LowestRTT { return &LowestRTT{} }

func (l *LowestRTT) Pick(up []uplink.Uplink, _ uplink.FlowKey) uplink.Uplink {
	live := Healthy(up)
	if len(live) == 0 {
		return nil
	}
	var best uplink.Uplink
	for _, u := range live {
		rtt := u.RTT()
		if rtt == 0 {
			continue // unknown / cold start
		}
		if best == nil || rtt < best.RTT() {
			best = u
		}
	}
	if best == nil {
		return live[0]
	}
	return best
}
