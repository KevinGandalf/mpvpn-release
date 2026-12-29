package balancer

import "github.com/KevinGandalf/mpvpn-win/internal/core/uplink"

type Failover struct{}

func NewFailover() *Failover { return &Failover{} }

func (f *Failover) Pick(up []uplink.Uplink, _ uplink.FlowKey) uplink.Uplink {
	for _, u := range up {
		if u.Healthy() {
			return u
		}
	}
	return nil
}
