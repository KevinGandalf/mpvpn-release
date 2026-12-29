package balancer

import (
	"hash/fnv"
	"math"

	"github.com/KevinGandalf/mpvpn-win/internal/core/uplink"
)

// StickyHash pins each source IP to one healthy uplink using weighted
// rendezvous (highest-random-weight) hashing. Every (source, uplink) pair gets a
// deterministic score and the highest-scoring healthy uplink wins, so:
//
//   - the mapping is stable across restarts (no state, fixed hash),
//   - weights shift the share of sources proportionally,
//   - when an uplink goes down only *its* sources move, and when it comes
//     back exactly those sources return. Sources on other uplinks keep their
//     public IP, unlike a modulo over the total weight, where any membership
//     change remaps almost everyone.
type StickyHash struct{}

func NewSticky() *StickyHash { return &StickyHash{} }

func (s *StickyHash) Pick(up []uplink.Uplink, f uplink.FlowKey) uplink.Uplink {
	var best uplink.Uplink
	bestScore := math.Inf(-1)
	src := f.Src.AsSlice()
	for _, u := range up {
		if !u.Healthy() {
			continue
		}
		if sc := rendezvousScore(src, u.Name(), weightOf(u)); best == nil || sc > bestScore {
			best, bestScore = u, sc
		}
	}
	return best
}

// rendezvousScore is the weighted HRW score -w / ln(h), h uniform in (0,1).
func rendezvousScore(src []byte, name string, weight int) float64 {
	h := fnv.New64a()
	_, _ = h.Write(src)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(name))
	x := mix64(h.Sum64())
	u := (float64(x>>11) + 0.5) / (1 << 53) // strictly inside (0,1)
	return -float64(weight) / math.Log(u)
}

// mix64 is the splitmix64 finalizer; FNV alone is too weak in the low bits
// for inputs that differ only slightly (neighbouring IPs).
func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

func weightOf(u uplink.Uplink) int {
	w := u.Weight()
	if w <= 0 {
		return 1
	}
	return w
}
