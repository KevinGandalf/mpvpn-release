package balancer

import (
	"sync"
	"time"

	"github.com/KevinGandalf/mpvpn-Full/internal/uplink"
)

// Bandwidth routes to the least-loaded healthy uplink (bps / weight).
// Missing samples are treated as 0 bps; ties break on fewest active flows.
type Bandwidth struct {
	mu       sync.Mutex
	samples  map[string]*bwSample
	interval time.Duration
}

type bwSample struct {
	lastBytes uint64
	lastTime  time.Time
	bps       float64
}

func NewBandwidth() *Bandwidth {
	return &Bandwidth{
		samples:  make(map[string]*bwSample),
		interval: 2 * time.Second,
	}
}

func (b *Bandwidth) Pick(up []uplink.Uplink, _ uplink.FlowKey) uplink.Uplink {
	live := Healthy(up)
	if len(live) == 0 {
		return nil
	}
	if len(live) == 1 {
		return live[0]
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	for _, u := range live {
		_, bytesIn, bytesOut, _ := u.Metrics().Snapshot()
		current := bytesIn + bytesOut
		s, ok := b.samples[u.Name()]
		if !ok {
			b.samples[u.Name()] = &bwSample{lastBytes: current, lastTime: now, bps: 0}
			continue
		}
		elapsed := now.Sub(s.lastTime)
		if elapsed >= b.interval {
			if current >= s.lastBytes {
				s.bps = float64(current-s.lastBytes) / elapsed.Seconds()
			}
			s.lastBytes = current
			s.lastTime = now
		}
	}

	var best uplink.Uplink
	bestRatio := 0.0
	for _, u := range live {
		s := b.samples[u.Name()]
		bps := 0.0
		if s != nil {
			bps = s.bps
		}
		ratio := bps / float64(weightOf(u))
		if best == nil {
			best = u
			bestRatio = ratio
			continue
		}
		if ratio < bestRatio || (ratio == bestRatio && u.Active() < best.Active()) {
			best = u
			bestRatio = ratio
		}
	}
	return best
}
