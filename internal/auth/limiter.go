package auth

import (
	"errors"
	"log/slog"
	"sync"
	"time"
)

// Limiter locks a client address out after maxLoginAttempts wrong secrets.
// It counts per address: a global counter let anyone on the LAN lock the
// admin out for good by sending five wrong passwords every 15 minutes.
type Limiter struct {
	mu       sync.Mutex
	failures map[string]*failure
}

func NewLimiter() *Limiter { return &Limiter{failures: map[string]*failure{}} }

type failure struct {
	count       int
	pending     int // checks running right now
	lockedUntil time.Time
	last        time.Time
}

// Try reserves one check of a secret (password, 2FA code, setup PIN) for
// client; done reports whether it was right. Running checks count towards the
// limit, so many requests at once get no more tries than one after the other.
func (l *Limiter) Try(client string) (done func(ok bool), err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	f := l.failures[client]
	if f != nil && now.Before(f.lockedUntil) {
		return nil, errors.New("too many attempts, locked for " + f.lockedUntil.Sub(now).Round(time.Second).String())
	}
	if f == nil {
		f = &failure{}
		l.failures[client] = f
	}
	if now.Sub(f.last) > lockoutDuration {
		f.count = 0
	}
	if f.count+f.pending >= maxLoginAttempts {
		return nil, errors.New("too many attempts at once, try again in a moment")
	}
	f.pending++
	return func(ok bool) {
		l.mu.Lock()
		defer l.mu.Unlock()
		f.pending--
		if !ok {
			l.recordFailure(client, f)
		} else if f.pending == 0 && f.count == 0 && time.Now().After(f.lockedUntil) && l.failures[client] == f {
			delete(l.failures, client)
		}
	}, nil
}

// Clear forgets the failed attempts of client after a complete login.
func (l *Limiter) Clear(client string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f := l.failures[client]; f != nil {
		f.count, f.lockedUntil = 0, time.Time{}
		if f.pending == 0 {
			delete(l.failures, client)
		}
	}
}

// recordFailure counts a wrong secret; l.mu is held.
func (l *Limiter) recordFailure(client string, f *failure) {
	now := time.Now()
	f.count++
	f.last = now
	if f.count >= maxLoginAttempts {
		f.lockedUntil = now.Add(lockoutDuration)
		f.count = 0
		slog.Warn("auth: client locked out after too many failed logins",
			"client", client, "locked_until", f.lockedUntil)
	}
	if len(l.failures) > 10000 { // bound memory under a spray of addresses
		for k, v := range l.failures {
			if v.pending == 0 && now.After(v.lockedUntil) && now.Sub(v.last) > lockoutDuration {
				delete(l.failures, k)
			}
		}
	}
}
