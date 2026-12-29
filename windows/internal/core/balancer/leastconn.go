package balancer

import "github.com/KevinGandalf/mpvpn-win/internal/core/uplink"

// LeastConn picks the healthy uplink with the fewest active flows relative to
// its weight, (active+1)/weight, so an uplink with weight 10 carries about ten
// times the flows of one with weight 1. Ties keep the configured order.
type LeastConn struct{}

func NewLeastConn() *LeastConn { return &LeastConn{} }

func (l *LeastConn) Pick(up []uplink.Uplink, _ uplink.FlowKey) uplink.Uplink {
	var best uplink.Uplink
	var bestLoad float64
	for _, u := range up {
		if !u.Healthy() {
			continue
		}
		load := float64(u.Active()+1) / float64(weightOf(u))
		if best == nil || load < bestLoad {
			best, bestLoad = u, load
		}
	}
	return best
}
