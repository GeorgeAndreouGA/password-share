package web

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// limiter is a per-client token bucket holding one minute's allowance.
type limiter struct {
	mu        sync.Mutex
	perMinute float64
	buckets   map[string]*bucket
	now       func() time.Time
	lastPrune time.Time
}

type bucket struct {
	tokens float64
	seen   time.Time
}

// Bounds memory when requests arrive from a very large number of addresses.
const maxBuckets = 50_000

func newLimiter(perMinute int, now func() time.Time) *limiter {
	return &limiter{perMinute: float64(perMinute), buckets: map[string]*bucket{}, now: now, lastPrune: now()}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()

	// A bucket idle for a minute is full again, so dropping it changes nothing.
	if now.Sub(l.lastPrune) >= time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.seen) >= time.Minute {
				delete(l.buckets, k)
			}
		}
		l.lastPrune = now
	}

	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= maxBuckets {
			return false
		}
		b = &bucket{tokens: l.perMinute, seen: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.perMinute, b.tokens+now.Sub(b.seen).Minutes()*l.perMinute)
	b.seen = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// clientKey identifies the caller for rate limiting. IPv6 clients are grouped
// by /64, which is what one subscriber normally controls.
func clientKey(r *http.Request, trustProxy bool) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if trustProxy {
		if real := r.Header.Get("X-Real-IP"); real != "" {
			host = real
		}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.String()
		}
	}
	return addr.String()
}
