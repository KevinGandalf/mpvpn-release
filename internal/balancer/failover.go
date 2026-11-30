package balancer

import "github.com/KevinGandalf/mpvpn-Full/internal/uplink"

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
