package providers

import (
	"context"
	"strings"
	"time"
)

// RenewEvery is how often to call Renew while connected.
const RenewEvery = 20 * time.Second

// Renew takes the place of Run on a PC, which is not on all day: a key may
// have run out while it was off, and nobody wants to wait ten minutes then.
// It renews tunnels that are due and those that do not answer.
func (m *Manager) Renew(ctx context.Context) {
	rotated := map[string]bool{} // providers whose tunnels were all just renewed
	for _, x := range m.List() {
		if x.RefreshHours <= 0 || rotated[x.Provider] || ctx.Err() != nil {
			continue
		}
		due := time.Since(x.LastRefresh) >= time.Duration(x.RefreshHours)*time.Hour
		m.mu.Lock()
		if up, known := m.healthy(x.Uplink); known && !up {
			m.down[x.Uplink]++
		} else {
			m.down[x.Uplink] = 0
		}
		if (due || m.down[x.Uplink] >= downChecks) && time.Since(x.LastAttempt) >= pause(x.LastError) {
			rctx, cancel := context.WithTimeout(ctx, time.Minute)
			_, _ = m.refreshLocked(rctx, x.Uplink, due)
			cancel()
			if _, ok := All[x.Provider].(rotator); ok && due {
				rotated[x.Provider] = true
			}
		}
		m.mu.Unlock()
	}
}

// pause is the least time between two attempts.
func pause(lastErr string) time.Duration {
	switch {
	case lastErr == "":
		return retryAfter
	case strings.Contains(lastErr, ErrAuth.Error()), strings.Contains(lastErr, ErrSession.Error()):
		return time.Hour // only the user can help; do not hammer the login
	}
	return 2 * time.Minute // most likely no network
}
