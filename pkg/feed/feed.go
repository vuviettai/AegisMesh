// Package feed implements the Decision Feed (§2.2): entity-level decisions
// and risk hints with mandatory TTL, tier checks, quotas and batch signing.
//
// Issuer runs in the control plane; NodeStore runs on every gateway node.
package feed

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/policy"
)

// TierMaxTTL is the maximum TTL a source of a given tier may set (§10.6).
var TierMaxTTL = map[string]int{"T0": 3600, "T1": 24 * 3600, "T2": 7 * 24 * 3600}

// TierActions lists decisions each tier may issue.
var tierActions = map[string]map[contract.Decision]bool{
	"T0": {contract.LogOnly: true, contract.Allow: true},
	"T1": {contract.LogOnly: true, contract.Allow: true, contract.RateLimit: true, contract.Challenge: true, contract.Tarpit: true, contract.Deceive: true, contract.Deny: true},
	"T2": {contract.LogOnly: true, contract.Allow: true, contract.RateLimit: true, contract.Challenge: true, contract.Tarpit: true, contract.Deceive: true, contract.Deny: true},
}

// Source tiers: which tier each registered source is allowed to act at.
var SourceTier = map[string]string{
	"behavior-detector": "T1",
	"deception":         "T1",
	"incident-response": "T2", // only after human approval
	"admin":             "T2",
	"ai-orchestrator":   "T0", // AI never issues T1+ alone (§10.2.4)
}

type Persist func(e contract.FeedEntry) error

// Issuer validates and sequences feed entries and fans them out.
type Issuer struct {
	mu          sync.Mutex
	seq         int64
	signer      *policy.Signer
	persist     Persist
	subs        map[int]chan contract.FeedBatch
	nextSub     int
	recent      []contract.FeedEntry // ring of entries still alive, for catch-up
	quotaPerMin int
	window      []time.Time
	tripped     bool
	now         func() time.Time
	OnTrip      func(reason string)
}

func NewIssuer(signer *policy.Signer, startSeq int64, quotaPerMin int, persist Persist) *Issuer {
	if quotaPerMin <= 0 {
		quotaPerMin = 600
	}
	return &Issuer{signer: signer, seq: startSeq, persist: persist, subs: map[int]chan contract.FeedBatch{}, quotaPerMin: quotaPerMin, now: time.Now}
}

func NewID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Restore loads still-valid entries (e.g. from PostgreSQL/Redis after restart).
func (is *Issuer) Restore(entries []contract.FeedEntry) {
	is.mu.Lock()
	defer is.mu.Unlock()
	now := is.now()
	for _, e := range entries {
		if e.Seq > is.seq {
			is.seq = e.Seq
		}
		if e.ExpiresAt.After(now) {
			is.recent = append(is.recent, e)
		}
	}
}

// Issue validates tier/TTL/quota, sequences, persists and broadcasts.
func (is *Issuer) Issue(entries ...contract.FeedEntry) ([]contract.FeedEntry, error) {
	is.mu.Lock()
	defer is.mu.Unlock()
	now := is.now()
	if is.tripped {
		return nil, fmt.Errorf("decision feed halted by quota breaker; manual reset required")
	}
	out := make([]contract.FeedEntry, 0, len(entries))
	for _, e := range entries {
		if err := check(&e); err != nil {
			return nil, err
		}
		if e.Kind == "decision" && e.Action != contract.LogOnly && e.Action != contract.Allow {
			// quota on blocking decisions per minute
			cut := now.Add(-time.Minute)
			w := is.window[:0]
			for _, t := range is.window {
				if t.After(cut) {
					w = append(w, t)
				}
			}
			is.window = w
			if len(is.window) >= is.quotaPerMin {
				is.tripped = true
				if is.OnTrip != nil {
					go is.OnTrip(fmt.Sprintf("more than %d blocking decisions/min", is.quotaPerMin))
				}
				return out, fmt.Errorf("decision quota exceeded (%d/min): feed halted", is.quotaPerMin)
			}
			is.window = append(is.window, now)
		}
		is.seq++
		e.Seq = is.seq
		if e.ID == "" {
			e.ID = NewID()
		}
		e.IssuedAt = now
		e.ExpiresAt = now.Add(time.Duration(e.TTLSeconds) * time.Second)
		if is.persist != nil {
			if err := is.persist(e); err != nil {
				return out, err
			}
		}
		out = append(out, e)
	}
	is.recent = append(is.recent, out...)
	is.gcLocked(now)
	if len(out) > 0 {
		b := is.signLocked(out)
		for _, ch := range is.subs {
			select {
			case ch <- b:
			default: // slow subscriber: it will resync via since=
			}
		}
	}
	return out, nil
}

func (is *Issuer) Reset() {
	is.mu.Lock()
	is.tripped = false
	is.window = nil
	is.mu.Unlock()
}

func (is *Issuer) Tripped() bool {
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.tripped
}

func check(e *contract.FeedEntry) error {
	tier, ok := SourceTier[e.Source]
	if !ok {
		return fmt.Errorf("unknown feed source %q", e.Source)
	}
	if e.Tier == "" {
		e.Tier = tier
	}
	if tierRank(e.Tier) > tierRank(tier) {
		return fmt.Errorf("source %s (max %s) cannot issue %s entries", e.Source, tier, e.Tier)
	}
	if e.EntityKey == "" {
		return fmt.Errorf("entity_key required")
	}
	if e.TTLSeconds <= 0 {
		return fmt.Errorf("ttl_seconds is mandatory")
	}
	if e.TTLSeconds > TierMaxTTL[e.Tier] {
		return fmt.Errorf("ttl %ds exceeds %s limit %ds", e.TTLSeconds, e.Tier, TierMaxTTL[e.Tier])
	}
	switch e.Kind {
	case "decision":
		if !tierActions[e.Tier][e.Action] {
			return fmt.Errorf("tier %s may not issue %s", e.Tier, e.Action)
		}
		if e.Tier == "T1" && isBroad(e.EntityKey) {
			return fmt.Errorf("T1 cannot act on broad entity %s (subnet/asn requires T2 approval)", e.EntityKey)
		}
	case "risk":
		if e.Score < 0 || e.Score > 100 {
			return fmt.Errorf("risk score out of range")
		}
	case "revoke":
		if e.RevokesID == "" {
			return fmt.Errorf("revoke needs revokes_id")
		}
	default:
		return fmt.Errorf("unknown kind %q", e.Kind)
	}
	if e.ReasonCode == "" {
		return fmt.Errorf("reason_code required")
	}
	return nil
}

func isBroad(key string) bool {
	return len(key) > 7 && (key[:7] == "subnet:" || key[:4] == "asn:")
}

func tierRank(t string) int {
	switch t {
	case "T0":
		return 0
	case "T1":
		return 1
	case "T2":
		return 2
	}
	return 9
}

func (is *Issuer) gcLocked(now time.Time) {
	alive := is.recent[:0]
	for _, e := range is.recent {
		if e.ExpiresAt.After(now) {
			alive = append(alive, e)
		}
	}
	is.recent = alive
}

func (is *Issuer) signLocked(entries []contract.FeedEntry) contract.FeedBatch {
	msg, _ := json.Marshal(entries)
	return contract.FeedBatch{
		FeedVersion: strconv.FormatInt(is.seq, 10),
		Entries:     entries,
		KeyID:       is.signer.KeyID,
		Signature:   is.signer.Sign(msg),
	}
}

// Since returns a signed batch of live entries with seq > since.
func (is *Issuer) Since(since int64) contract.FeedBatch {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.gcLocked(is.now())
	var out []contract.FeedEntry
	for _, e := range is.recent {
		if e.Seq > since {
			out = append(out, e)
		}
	}
	if out == nil {
		out = []contract.FeedEntry{}
	}
	return is.signLocked(out)
}

// Subscribe returns a channel of batches and a cancel func.
func (is *Issuer) Subscribe() (<-chan contract.FeedBatch, func()) {
	is.mu.Lock()
	defer is.mu.Unlock()
	id := is.nextSub
	is.nextSub++
	ch := make(chan contract.FeedBatch, 64)
	is.subs[id] = ch
	return ch, func() {
		is.mu.Lock()
		delete(is.subs, id)
		is.mu.Unlock()
	}
}

func (is *Issuer) Active() []contract.FeedEntry {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.gcLocked(is.now())
	return append([]contract.FeedEntry(nil), is.recent...)
}

func (is *Issuer) Seq() int64 {
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.seq
}

// ---------------- node side ----------------

// NodeStore holds live feed state on a gateway node.
type NodeStore struct {
	mu        sync.RWMutex
	verifier  *policy.Verifier
	decisions map[string]contract.FeedEntry // entity -> strictest live decision
	risks     map[string]contract.FeedEntry
	byID      map[string]string // id -> entity key
	seq       int64
	now       func() time.Time
}

func NewNodeStore(v *policy.Verifier) *NodeStore {
	return &NodeStore{verifier: v, decisions: map[string]contract.FeedEntry{}, risks: map[string]contract.FeedEntry{}, byID: map[string]string{}, now: time.Now}
}

func (n *NodeStore) SetVerifier(v *policy.Verifier) {
	n.mu.Lock()
	n.verifier = v
	n.mu.Unlock()
}

// Apply verifies and applies a batch.
func (n *NodeStore) Apply(b contract.FeedBatch) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.verifier == nil {
		return fmt.Errorf("no verifier")
	}
	msg, _ := json.Marshal(b.Entries)
	if err := n.verifier.Verify(b.KeyID, msg, b.Signature); err != nil {
		return fmt.Errorf("feed batch: %w", err)
	}
	now := n.now()
	for _, e := range b.Entries {
		if e.Seq > n.seq {
			n.seq = e.Seq
		}
		if !e.ExpiresAt.After(now) {
			continue
		}
		// Defense in depth: re-check TTL against the tier ceiling.
		if max, ok := TierMaxTTL[e.Tier]; !ok || e.ExpiresAt.Sub(e.IssuedAt) > time.Duration(max)*time.Second+time.Minute {
			continue
		}
		switch e.Kind {
		case "decision":
			cur, ok := n.decisions[e.EntityKey]
			if !ok || !cur.ExpiresAt.After(now) || e.Action.Severity() >= cur.Action.Severity() {
				n.decisions[e.EntityKey] = e
				n.byID[e.ID] = e.EntityKey
			}
		case "risk":
			n.risks[e.EntityKey] = e
		case "revoke":
			if key, ok := n.byID[e.RevokesID]; ok {
				if d, ok := n.decisions[key]; ok && d.ID == e.RevokesID {
					delete(n.decisions, key)
				}
			}
		}
	}
	return nil
}

func (n *NodeStore) Seq() int64 {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.seq
}

// Lookup returns the strictest live decision across keys, per-key risk
// scores and the union of feed signals.
func (n *NodeStore) Lookup(keys []string) (best *contract.FeedEntry, scores map[string]int, signals []string) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	now := n.now()
	scores = map[string]int{}
	seen := map[string]bool{}
	for _, k := range keys {
		if k == "" {
			continue
		}
		if d, ok := n.decisions[k]; ok && d.ExpiresAt.After(now) {
			if best == nil || d.Action.Severity() > best.Action.Severity() {
				dd := d
				best = &dd
			}
		}
		if r, ok := n.risks[k]; ok && r.ExpiresAt.After(now) {
			scores[k] = r.Score
			for _, s := range r.Signals {
				if !seen[s] {
					seen[s] = true
					signals = append(signals, s)
				}
			}
		}
	}
	return
}

// GC drops expired entries.
func (n *NodeStore) GC() {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	for k, d := range n.decisions {
		if !d.ExpiresAt.After(now) {
			delete(n.decisions, k)
			delete(n.byID, d.ID)
		}
	}
	for k, r := range n.risks {
		if !r.ExpiresAt.After(now) {
			delete(n.risks, k)
		}
	}
}

func (n *NodeStore) Counts() (decisions, risks int) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return len(n.decisions), len(n.risks)
}
