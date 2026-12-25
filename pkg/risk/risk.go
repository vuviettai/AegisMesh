// Package risk keeps decaying per-entity risk scores with signal dedup
// (§5.1, §5.2, §8.1). Used node-locally (local signals) and by the
// behavior detector (windowed signals).
package risk

import (
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

// HalfLife per entity type prefix ("ip:", "fp:", ...).
var HalfLife = map[string]time.Duration{
	"ip":      10 * time.Minute,
	"subnet":  30 * time.Minute,
	"fp":      30 * time.Minute,
	"session": 30 * time.Minute,
	"subject": 60 * time.Minute,
	"apikey":  60 * time.Minute,
	"asn":     60 * time.Minute,
}

const (
	MaxScore     = 100.0
	SignalMemory = 15 * time.Minute
)

type entity struct {
	contrib map[string]float64 // signal -> total contribution (for caps)
	score   float64
	updated time.Time
	signals map[string]time.Time // signal -> last seen
	dedup   map[string]time.Time // dedup key -> expiry
}

type Store struct {
	mu      sync.Mutex
	m       map[string]*entity
	maxSize int
	now     func() time.Time
}

func NewStore(maxSize int) *Store {
	if maxSize <= 0 {
		maxSize = 200_000
	}
	return &Store{m: map[string]*entity{}, maxSize: maxSize, now: time.Now}
}

// SetClock is for tests and replays.
func (s *Store) SetClock(f func() time.Time) { s.now = f }

func halfLife(key string) time.Duration {
	if i := strings.IndexByte(key, ':'); i > 0 {
		if h, ok := HalfLife[key[:i]]; ok {
			return h
		}
	}
	return 15 * time.Minute
}

func (e *entity) decay(key string, now time.Time) {
	if e.updated.IsZero() {
		e.updated = now
		return
	}
	dt := now.Sub(e.updated)
	if dt > 0 {
		f := math.Pow(0.5, float64(dt)/float64(halfLife(key)))
		e.score *= f
		for k := range e.contrib {
			e.contrib[k] *= f
		}
		e.updated = now
	}
}

// Add adds weight for signal on entity key unless dedupKey was already
// counted within dedupTTL. cap limits the total contribution of this signal
// (0 = no cap beyond MaxScore). Returns the new score.
func (s *Store) Add(key, signal string, weight int, dedupKey string, dedupTTL time.Duration) int {
	return s.AddCapped(key, signal, weight, dedupKey, dedupTTL, 0)
}

// AddCapped is Add with a per-signal contribution cap (e.g. SIG-SENSITIVE-PROBE +15 each, cap 45).
func (s *Store) AddCapped(key, signal string, weight int, dedupKey string, dedupTTL time.Duration, capTotal int) int {
	if key == "" || strings.HasSuffix(key, ":") {
		return 0
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.m[key]
	if e == nil {
		if len(s.m) >= s.maxSize {
			s.evictLocked(now)
		}
		e = &entity{signals: map[string]time.Time{}, dedup: map[string]time.Time{}}
		s.m[key] = e
	}
	e.decay(key, now)
	e.signals[signal] = now
	if dedupKey != "" {
		if exp, ok := e.dedup[dedupKey]; ok && now.Before(exp) {
			return int(e.score)
		}
		e.dedup[dedupKey] = now.Add(dedupTTL)
	}
	w := float64(weight)
	if capTotal > 0 {
		if e.contrib == nil {
			e.contrib = map[string]float64{}
		}
		left := float64(capTotal) - e.contrib[signal]
		if left <= 0 {
			return int(e.score)
		}
		w = math.Min(w, left)
		e.contrib[signal] += w
	}
	e.score = math.Min(MaxScore, e.score+w)
	return int(e.score)
}

// Floor raises the score to at least v (fp_combo propagation, §5.1).
func (s *Store) Floor(key string, v int, signal string) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.m[key]
	if e == nil {
		e = &entity{signals: map[string]time.Time{}, dedup: map[string]time.Time{}}
		s.m[key] = e
	}
	e.decay(key, now)
	if e.score < float64(v) {
		e.score = float64(v)
	}
	if signal != "" {
		e.signals[signal] = now
	}
}

// Score returns the decayed score and the signals seen within SignalMemory.
func (s *Store) Score(key string) (int, []string) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.m[key]
	if e == nil {
		return 0, nil
	}
	e.decay(key, now)
	var sigs []string
	for sig, t := range e.signals {
		if now.Sub(t) <= SignalMemory {
			sigs = append(sigs, sig)
		}
	}
	sort.Strings(sigs)
	return int(math.Round(e.score)), sigs
}

// HasDedup reports whether dedupKey is active for key (used for "distinct" counting).
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// Sweep removes entities whose score decayed below 1 and that have no recent signals.
func (s *Store) Sweep() int {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, e := range s.m {
		e.decay(k, now)
		for dk, exp := range e.dedup {
			if now.After(exp) {
				delete(e.dedup, dk)
			}
		}
		recent := false
		for _, t := range e.signals {
			if now.Sub(t) <= SignalMemory {
				recent = true
				break
			}
		}
		if e.score < 1 && !recent {
			delete(s.m, k)
			n++
		}
	}
	return n
}

func (s *Store) evictLocked(now time.Time) {
	// Drop the 10% least recently updated entities.
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(s.m))
	for k, e := range s.m {
		all = append(all, kv{k, e.updated})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for i := 0; i < len(all)/10+1 && i < len(all); i++ {
		delete(s.m, all[i].k)
	}
}

// Snapshot returns all entities with score >= min (for publishing risk hints).
type Entry struct {
	Key     string
	Score   int
	Signals []string
}

func (s *Store) Above(min int) []Entry {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Entry
	for k, e := range s.m {
		e.decay(k, now)
		if int(e.score) >= min {
			var sigs []string
			for sig, t := range e.signals {
				if now.Sub(t) <= SignalMemory {
					sigs = append(sigs, sig)
				}
			}
			sort.Strings(sigs)
			out = append(out, Entry{k, int(e.score), sigs})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}
