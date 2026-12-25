package engine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"sync"
	"time"
)

func newRequestID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// SHA256Hex is exported for tooling (verified agent key hashes).
func SHA256Hex(s string) string { return sha256Hex(s) }

// Limiter is a fixed-window counter per key (node-local; Redis-backed
// limiting across nodes is a P2 follow-up).
type Limiter struct {
	mu sync.Mutex
	m  map[string]*window
}

type window struct {
	start time.Time
	n     int
}

func NewLimiter() *Limiter { return &Limiter{m: map[string]*window{}} }

// Allow counts one request and reports whether it is within limit per window.
func (l *Limiter) Allow(key string, limit int, per time.Duration) bool {
	if limit <= 0 {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.m[key]
	if w == nil || now.Sub(w.start) >= per {
		w = &window{start: now}
		l.m[key] = w
		if len(l.m) > 200_000 {
			for k, x := range l.m {
				if now.Sub(x.start) >= per {
					delete(l.m, k)
				}
			}
		}
	}
	w.n++
	return w.n <= limit
}

// statusCounters tracks 404/403 ratio per IP in a 1-minute window (SIG-404-BURST).
type statusCounters struct {
	mu sync.Mutex
	m  map[string]*sc
}

type sc struct {
	start      time.Time
	total, bad int
}

func newStatusCounters() *statusCounters { return &statusCounters{m: map[string]*sc{}} }

func (s *statusCounters) add(key string, bad bool) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.m[key]
	if c == nil || now.Sub(c.start) > time.Minute {
		c = &sc{start: now}
		s.m[key] = c
		if len(s.m) > 200_000 {
			for k, x := range s.m {
				if now.Sub(x.start) > time.Minute {
					delete(s.m, k)
				}
			}
		}
	}
	c.total++
	if bad {
		c.bad++
	}
}

func (s *statusCounters) burst(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.m[key]
	return c != nil && time.Since(c.start) <= time.Minute && c.total >= 20 && c.bad*2 > c.total
}

// fpBaseline tracks, per fingerprint, which IPs used it recently and whether
// they were clean. A fingerprint seen on >= 3 clean IPs in 30 minutes is
// "common" (a mainstream browser build) and does not inherit local risk.
type fpBaseline struct {
	mu sync.Mutex
	m  map[string]map[string]fpSeen
}

type fpSeen struct {
	t     time.Time
	clean bool
}

func newFPBaseline() *fpBaseline { return &fpBaseline{m: map[string]map[string]fpSeen{}} }

func (b *fpBaseline) observe(fp, ip string, clean bool) bool {
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	ips := b.m[fp]
	if ips == nil {
		if len(b.m) > 100_000 {
			b.m = map[string]map[string]fpSeen{}
		}
		ips = map[string]fpSeen{}
		b.m[fp] = ips
	}
	prev, ok := ips[ip]
	// once dirty, an IP stays dirty for this fp until it ages out
	ips[ip] = fpSeen{t: now, clean: clean && (!ok || prev.clean)}
	n := 0
	for k, v := range ips {
		if now.Sub(v.t) > 30*time.Minute {
			delete(ips, k)
			continue
		}
		if v.clean {
			n++
		}
	}
	return n >= 3
}

// idTracker detects sequential resource-id enumeration per (who, route):
// >= 15 distinct ids in 10 minutes, >= 70% of gaps <= 3.
type idTracker struct {
	mu sync.Mutex
	m  map[string]*idWin
}

type idWin struct {
	start time.Time
	ids   map[int]bool
	fired bool
}

func newIDTracker() *idTracker { return &idTracker{m: map[string]*idWin{}} }

func (t *idTracker) add(key, id string) bool {
	n := 0
	for _, c := range id {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
		if n > 1<<40 {
			return false
		}
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	w := t.m[key]
	if w == nil || now.Sub(w.start) > 10*time.Minute {
		if len(t.m) > 100_000 {
			t.m = map[string]*idWin{}
		}
		w = &idWin{start: now, ids: map[int]bool{}}
		t.m[key] = w
	}
	if len(w.ids) < 500 {
		w.ids[n] = true
	}
	if len(w.ids) < 15 {
		return false
	}
	keys := make([]int, 0, len(w.ids))
	for k := range w.ids {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	seq := 0
	for i := 1; i < len(keys); i++ {
		if keys[i]-keys[i-1] <= 3 {
			seq++
		}
	}
	return float64(seq) >= 0.7*float64(len(keys)-1)
}
