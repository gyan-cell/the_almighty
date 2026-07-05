package httpengine

import (
	"context"
	"sync"
	"time"
)

// Per-host throttling: a global, host-aware scheduler that caps concurrent
// requests per host and (optionally) enforces a minimum interval between them.
// Prevents the multi-surface × payload × headless fan-out from hammering a single
// target into a DoS. Defaults are permissive; tune with SetRateLimit.

var (
	rlMu         sync.Mutex
	hostLimiters = map[string]*hostLimiter{}
	perHostConc  = 16
	minInterval  time.Duration // 0 = no inter-request delay
)

type hostLimiter struct {
	sem  chan struct{}
	mu   sync.Mutex
	last time.Time
}

// SetRateLimit configures the per-host concurrency cap and minimum interval
// between requests to the same host. conc<=0 keeps the current value.
func SetRateLimit(conc int, interval time.Duration) {
	rlMu.Lock()
	defer rlMu.Unlock()
	if conc > 0 {
		perHostConc = conc
	}
	minInterval = interval
	hostLimiters = map[string]*hostLimiter{} // rebuild lazily with new size
}

func limiterFor(host string) *hostLimiter {
	rlMu.Lock()
	defer rlMu.Unlock()
	l, ok := hostLimiters[host]
	if !ok {
		l = &hostLimiter{sem: make(chan struct{}, perHostConc)}
		hostLimiters[host] = l
	}
	return l
}

// acquire blocks until a slot for host is free (respecting ctx cancellation) and
// enforces the minimum inter-request interval.
func (h *hostLimiter) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if minInterval > 0 {
		h.mu.Lock()
		wait := time.Until(h.last.Add(minInterval))
		if wait > 0 {
			h.mu.Unlock()
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				<-h.sem
				return ctx.Err()
			}
			h.mu.Lock()
		}
		h.last = time.Now()
		h.mu.Unlock()
	}
	return nil
}

func (h *hostLimiter) release() { <-h.sem }
