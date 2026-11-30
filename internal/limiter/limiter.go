package limiter

import (
	"log/slog"
	"sync"
	"sync/atomic"
)

// Limiter enforces global and per-uplink connection limits with CAS loops.
type Limiter struct {
	globalMax    int64
	perUplinkMax int64
	globalCount  atomic.Int64

	mu          sync.Mutex
	uplinkCount map[string]*atomic.Int64
}

func New(globalMax, perUplinkMax int64, uplinkNames []string) *Limiter {
	l := &Limiter{
		globalMax:    globalMax,
		perUplinkMax: perUplinkMax,
		uplinkCount:  make(map[string]*atomic.Int64, len(uplinkNames)),
	}
	for _, name := range uplinkNames {
		l.uplinkCount[name] = &atomic.Int64{}
	}
	return l
}

func (l *Limiter) Ensure(name string) {
	l.counter(name)
}

func (l *Limiter) counter(name string) *atomic.Int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c, ok := l.uplinkCount[name]; ok {
		return c
	}
	c := &atomic.Int64{}
	l.uplinkCount[name] = c
	return c
}

// Acquire attempts to acquire a connection slot for the given uplink.
func (l *Limiter) Acquire(uplinkName string) bool {
	if l.globalMax > 0 {
		for {
			cur := l.globalCount.Load()
			if cur >= l.globalMax {
				slog.Warn("limiter: global connection limit reached",
					"current", cur, "max", l.globalMax)
				return false
			}
			if l.globalCount.CompareAndSwap(cur, cur+1) {
				break
			}
		}
	}

	if l.perUplinkMax > 0 && uplinkName != "" {
		counter := l.counter(uplinkName)
		for {
			uc := counter.Load()
			if uc >= l.perUplinkMax {
				l.decGlobal()
				slog.Warn("limiter: per-uplink connection limit reached",
					"uplink", uplinkName, "current", uc, "max", l.perUplinkMax)
				return false
			}
			if counter.CompareAndSwap(uc, uc+1) {
				return true
			}
		}
	}
	return true
}

func (l *Limiter) Release(uplinkName string) {
	l.decGlobal()
	if uplinkName == "" {
		return
	}
	counter := l.counter(uplinkName)
	for {
		uc := counter.Load()
		if uc <= 0 {
			return
		}
		if counter.CompareAndSwap(uc, uc-1) {
			return
		}
	}
}

func (l *Limiter) decGlobal() {
	for {
		cur := l.globalCount.Load()
		if cur <= 0 {
			return
		}
		if l.globalCount.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}

func (l *Limiter) GlobalActive() int64 {
	return l.globalCount.Load()
}

func (l *Limiter) UplinkActive(name string) int64 {
	l.mu.Lock()
	c, ok := l.uplinkCount[name]
	l.mu.Unlock()
	if !ok {
		return 0
	}
	return c.Load()
}
