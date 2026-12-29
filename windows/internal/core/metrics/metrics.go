package metrics

import "sync/atomic"

type Counter struct {
	Requests atomic.Uint64
	BytesIn  atomic.Uint64
	BytesOut atomic.Uint64
	Active   atomic.Int64
}

func (c *Counter) AddRequest() { c.Requests.Add(1) }
func (c *Counter) AddIn(n int) {
	if n > 0 {
		c.BytesIn.Add(uint64(n))
	}
}
func (c *Counter) AddOut(n int) {
	if n > 0 {
		c.BytesOut.Add(uint64(n))
	}
}
func (c *Counter) IncActive() { c.Active.Add(1) }
func (c *Counter) DecActive() { c.Active.Add(-1) }

func (c *Counter) Snapshot() (requests, in, out uint64, active int64) {
	return c.Requests.Load(), c.BytesIn.Load(), c.BytesOut.Load(), c.Active.Load()
}
