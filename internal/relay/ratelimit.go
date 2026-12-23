package relay

import (
	"net/http"
	"net/netip"
	"sync"
	"time"

	"claimcheck/internal/shared"
)

const maxRateLimitBuckets = 20_000

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rateBucket
}

type rateBucket struct {
	windowStart int64
	count       int
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: map[string]*rateBucket{}}
}

func (l *rateLimiter) Allow(key string, limit int, window time.Duration) bool {
	if limit <= 0 || window <= 0 {
		return true
	}
	now := time.Now()
	windowNanos := window.Nanoseconds()
	start := (now.UnixNano() / windowNanos) * windowNanos
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) >= maxRateLimitBuckets {
		for k, b := range l.buckets {
			if b.windowStart != start {
				delete(l.buckets, k)
			}
		}
		if _, exists := l.buckets[key]; !exists && len(l.buckets) >= maxRateLimitBuckets {
			// Still saturated by keys in the current window: evict part of the
			// table so memory stays bounded even under high key cardinality.
			target := maxRateLimitBuckets / 2
			for k := range l.buckets {
				delete(l.buckets, k)
				if len(l.buckets) <= target {
					break
				}
			}
		}
	}
	b := l.buckets[key]
	if b == nil || b.windowStart != start {
		l.buckets[key] = &rateBucket{windowStart: start, count: 1}
		return true
	}
	b.count++
	return b.count <= limit
}

func relayClientIP(r *http.Request, trusted []netip.Prefix) string {
	return shared.ClientIP(r, trusted)
}
