package httpapi

import (
	"sync"
	"time"
)

// limiter is an in-memory token bucket keyed by client IP.
//
// It only counts inside this process. A second machine would grant a second
// budget, so the deployment runs one machine (see fly.toml). That is a real
// limit of this design, not an accident.
type limiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*bucket
}

type bucket struct {
	tokens  float64
	updated time.Time
}

func newLimiter(perMinute, burst int) *limiter {
	return &limiter{
		rate:    float64(perMinute) / 60,
		burst:   float64(burst),
		buckets: make(map[string]*bucket),
	}
}

func (l *limiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[ip]
	if !ok {
		// Drop quiet buckets so a scan of source addresses cannot grow this
		// map without bound. The bucket holds a count, not a secret.
		if len(l.buckets) > 4096 {
			cutoff := now.Add(-10 * time.Minute)
			for k, old := range l.buckets {
				if old.updated.Before(cutoff) {
					delete(l.buckets, k)
				}
			}
		}
		b = &bucket{tokens: l.burst, updated: now}
		l.buckets[ip] = b
	}
	elapsed := now.Sub(b.updated).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.updated = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
