// Package signals is the behavior detector (§5): windowed signals over the
// AccessEvent stream, entity correlation (fp_combo propagation against IP
// rotation) and risk hints published to the Decision Feed.
package signals

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/policy"
	"aegismesh.local/aegismesh/pkg/risk"
)

type rec struct {
	t        time.Time
	status   int
	path     string // path_norm_hash
	matched  bool
	class    string
	route    string
	resource string
	inject   bool // WAF injection/traversal family
	bytes    int64
}

type window struct {
	recs []rec
	// docs fetch time (SIG-DOC-THEN-PROBE)
	lastDocs time.Time
}

func (w *window) add(r rec, keep time.Duration) {
	w.recs = append(w.recs, r)
	cut := r.t.Add(-keep)
	i := 0
	for i < len(w.recs) && w.recs[i].t.Before(cut) {
		i++
	}
	if i > 0 {
		w.recs = append(w.recs[:0], w.recs[i:]...)
	}
	if len(w.recs) > 600 {
		w.recs = w.recs[len(w.recs)-600:]
	}
}

func (w *window) since(t time.Time) []rec {
	i := sort.Search(len(w.recs), func(i int) bool { return !w.recs[i].t.Before(t) })
	return w.recs[i:]
}

// IncidentHint is raised for high-confidence signals and campaigns.
type IncidentHint struct {
	CampaignKey    string
	Title          string
	Severity       string
	AdversaryClass string
	Entities       []string
	Signals        []string
	Confidence     float64
	EventID        string
}

type Detector struct {
	mu         sync.Mutex
	Risk       *risk.Store
	weights    map[string]int
	wins       map[string]*window
	fpIPs      map[string]map[string]time.Time // fp -> ip -> last seen
	fpAll      map[string]map[string]time.Time // fp -> all ips (baseline rarity)
	pending    map[string]bool                 // entities whose score changed since last publish
	lastPub    map[string]int
	now        func() time.Time
	OnIncident func(IncidentHint)
	Processed  int64
}

func New() *Detector {
	return &Detector{
		Risk: risk.NewStore(0), weights: policy.DefaultSignalWeights,
		wins: map[string]*window{}, fpIPs: map[string]map[string]time.Time{}, fpAll: map[string]map[string]time.Time{},
		pending: map[string]bool{}, lastPub: map[string]int{}, now: time.Now,
	}
}

// SetWeights applies the published policy's signal weights.
func (d *Detector) SetWeights(w map[string]int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	m := map[string]int{}
	for k, v := range policy.DefaultSignalWeights {
		m[k] = v
	}
	for k, v := range w {
		m[k] = v
	}
	d.weights = m
}

// SetClock uses event time (replays/backtests).
func (d *Detector) SetClock(f func() time.Time) {
	d.now = f
	d.Risk.SetClock(f)
}

func keysOf(e *contract.AccessEvent) (ip, subnet, fp, session, subject string) {
	pre := func(p, v string) string {
		if v == "" {
			return ""
		}
		return p + v
	}
	return pre("ip:", e.Client.IPPseudo), pre("subnet:", e.Client.SubnetPseudo), pre("fp:", e.Client.FPCombo),
		pre("session:", e.Identity.SessionHash), pre("subject:", firstNonEmpty(e.Identity.SubjectHash, e.Identity.APIKeyID))
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func isInjection(ids []string) bool {
	for _, id := range ids {
		if strings.HasPrefix(id, "93") || strings.HasPrefix(id, "94") {
			return true
		}
	}
	return false
}

func (d *Detector) win(key string) *window {
	w := d.wins[key]
	if w == nil {
		w = &window{}
		d.wins[key] = w
	}
	return w
}

func (d *Detector) add(key, sig, dedup string, ttl time.Duration, capTotal int, hit map[string]bool) {
	if key == "" {
		return
	}
	d.Risk.AddCapped(key, sig, d.weights[sig], dedup, ttl, capTotal)
	d.pending[key] = true
	hit[sig] = true
}

// Process ingests one event.
func (d *Detector) Process(e contract.AccessEvent) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Processed++
	now := e.Timestamp
	if now.IsZero() {
		now = d.now()
	}
	ip, subnet, fp, session, subject := keysOf(&e)
	hit := map[string]bool{}
	// Carry signals to the fingerprint only for tooling fingerprints; browser
	// fingerprints are shared by many people and get risk only through the
	// propagation rule below (§5.1, §18).
	targets := []string{ip, session}
	tooling := false
	switch e.Client.UAFamily {
	case "library", "scanner", "headless", "empty":
		tooling = true
	}
	for _, s := range e.LocalSignals {
		if s == "SIG-FP-MISMATCH" {
			tooling = true
		}
	}
	if tooling {
		targets = append(targets, fp)
	}

	// 1. Carry high-confidence local signals (cross-node aggregation).
	for _, s := range e.LocalSignals {
		switch s {
		case "SIG-HONEY-HIT", "SIG-HIDDEN-LINK", "SIG-CANARY-USE", "SIG-SENSITIVE-PROBE", "SIG-SCANNER-UA", "SIG-FP-MISMATCH", "SIG-WAF-ANOMALY":
			dedup := s + ":" + e.PathNormHash
			capTotal := 0
			if s == "SIG-SENSITIVE-PROBE" {
				capTotal = 45
			}
			if s == "SIG-SCANNER-UA" || s == "SIG-FP-MISMATCH" {
				dedup = s
			}
			for _, k := range targets {
				d.add(k, s, dedup, 10*time.Minute, capTotal, hit)
			}
		}
	}

	behavioral := e.Client.VerifiedAgentID == ""
	r := rec{t: now, status: e.Status, path: e.PathNormHash, matched: e.RouteMatched, class: e.PathClass, route: e.RouteID,
		resource: e.ResourceID, inject: isInjection(e.WAFRuleIDs), bytes: e.BytesOut}

	if behavioral {
		wkeys := []string{ip, session, subject}
		if tooling {
			wkeys = append(wkeys, fp)
		}
		for _, k := range wkeys {
			if k == "" {
				continue
			}
			w := d.win(k)
			if e.PathClass == contract.PathClassDocs {
				w.lastDocs = now
			}
			w.add(r, 10*time.Minute)
			d.windowSignals(k, w, now, &e, hit)
		}
	}

	// 2. fp_combo propagation (§5.1): an fp that is high-risk on >= 3 IPs
	// floors every IP carrying it — unless the fp is common in the baseline.
	if fp != "" && ip != "" {
		all := d.fpAll[fp]
		if all == nil {
			all = map[string]time.Time{}
			d.fpAll[fp] = all
		}
		all[ip] = now
		if sc, _ := d.Risk.Score(ip); sc >= 40 {
			m := d.fpIPs[fp]
			if m == nil {
				m = map[string]time.Time{}
				d.fpIPs[fp] = m
			}
			m[ip] = now
		}
		highIPs := 0
		for k, t := range d.fpIPs[fp] {
			if now.Sub(t) > 30*time.Minute {
				delete(d.fpIPs[fp], k)
				continue
			}
			highIPs++
		}
		live := 0
		for k, t := range all {
			if now.Sub(t) > 30*time.Minute {
				delete(all, k)
				continue
			}
			live++
		}
		if highIPs >= 3 && float64(highIPs) >= 0.5*float64(live) {
			d.Risk.Floor(fp, 60, "SIG-FP-PROPAGATED")
			d.pending[fp] = true
			hit["SIG-FP-PROPAGATED"] = true
			if subnet != "" {
				d.Risk.Floor(subnet, 40, "") // risk hint only (risk.subnet); T1 never blocks subnets
				d.pending[subnet] = true
			}
		}
	}

	// 3. Incidents.
	d.incidents(&e, ip, fp, session, hit)
}

func (d *Detector) windowSignals(k string, w *window, now time.Time, e *contract.AccessEvent, hit map[string]bool) {
	isIP := strings.HasPrefix(k, "ip:")
	isSess := strings.HasPrefix(k, "session:")
	isFP := strings.HasPrefix(k, "fp:")
	isSubj := strings.HasPrefix(k, "subject:")

	// SIG-404-BURST: >50% 404/403 and >= 20 requests in 1 minute.
	if isIP || isSess {
		last := w.since(now.Add(-time.Minute))
		bad := 0
		for _, r := range last {
			if r.status == 404 || r.status == 403 {
				bad++
			}
		}
		if len(last) >= 20 && bad*2 > len(last) {
			d.add(k, "SIG-404-BURST", "404:"+strconv.FormatInt(now.Unix()/60, 10), time.Minute, 0, hit)
		}
	}
	// SIG-UNMATCHED-DIVERSITY: distinct unmatched paths in 5 minutes, +10 per step.
	if isIP || isFP {
		seen := map[string]bool{}
		for _, r := range w.since(now.Add(-5 * time.Minute)) {
			if !r.matched {
				seen[r.path] = true
			}
		}
		for _, step := range []int{5, 10, 20, 40} {
			if len(seen) >= step {
				d.add(k, "SIG-UNMATCHED-DIVERSITY", "ud:"+strconv.Itoa(step), 5*time.Minute, 40, hit)
			}
		}
	}
	// SIG-PARAM-FUZZ: injection/traversal hits on >= 3 distinct paths/params in 5 minutes.
	if isIP || isSess {
		paths := map[string]bool{}
		n := 0
		for _, r := range w.since(now.Add(-5 * time.Minute)) {
			if r.inject {
				paths[r.path+r.resource] = true
				n++
			}
		}
		if n >= 3 && len(paths) >= 2 {
			d.add(k, "SIG-PARAM-FUZZ", "fuzz", 5*time.Minute, 0, hit)
		}
	}
	// SIG-ERROR-HARVEST: high 5xx ratio caused by the client.
	if isIP || isSess {
		last := w.since(now.Add(-5 * time.Minute))
		n5 := 0
		for _, r := range last {
			if r.status >= 500 {
				n5++
			}
		}
		if len(last) >= 10 && float64(n5) > 0.3*float64(len(last)) {
			d.add(k, "SIG-ERROR-HARVEST", "err", 5*time.Minute, 0, hit)
		}
	}
	// SIG-DOC-THEN-PROBE: docs (openapi/js bundle) then an unmatched/honeytoken/admin path within 60s.
	if (isSess || isIP) && !w.lastDocs.IsZero() && now.Sub(w.lastDocs) <= 60*time.Second && now.After(w.lastDocs) {
		if !e.RouteMatched || e.PathClass == contract.PathClassHoneytoken || e.RouteClass == "admin" {
			d.add(k, "SIG-DOC-THEN-PROBE", "dtp", 10*time.Minute, 0, hit)
		}
	}
	// SIG-TIMING-AGENT: read→think→act rhythm: gaps 1–15s, low variance, no static assets.
	if isSess || isIP {
		last := w.since(now.Add(-10 * time.Minute))
		if len(last) >= 6 {
			var gaps []float64
			static := 0
			for i, r := range last {
				if r.class == contract.PathClassStatic {
					static++
				}
				if i > 0 {
					gaps = append(gaps, r.t.Sub(last[i-1].t).Seconds())
				}
			}
			if static == 0 && len(gaps) >= 5 {
				mean, sd := meanSD(gaps)
				if mean >= 1 && mean <= 15 && sd/mean < 0.6 {
					d.add(k, "SIG-TIMING-AGENT", "timing", 10*time.Minute, 0, hit)
				}
			}
		}
	}
	// SIG-ID-ENUM: many distinct, mostly sequential ids on one resource route.
	if isSubj || isIP || isSess {
		byRoute := map[string][]int{}
		for _, r := range w.since(now.Add(-10 * time.Minute)) {
			if r.resource == "" || r.route == "" {
				continue
			}
			if n, err := strconv.Atoi(r.resource); err == nil {
				byRoute[r.route] = append(byRoute[r.route], n)
			}
		}
		for route, ids := range byRoute {
			u := uniqInts(ids)
			if len(u) < 15 {
				continue
			}
			seq := 0
			for i := 1; i < len(u); i++ {
				if u[i]-u[i-1] <= 3 {
					seq++
				}
			}
			if float64(seq) >= 0.7*float64(len(u)-1) {
				d.add(k, "SIG-ID-ENUM", "enum:"+route, 10*time.Minute, 0, hit)
			}
		}
	}
	// SIG-VOLUME-EGRESS from egress findings.
	for _, f := range e.EgressFindings {
		if f.FindingType == "volume" {
			d.add(k, "SIG-VOLUME-EGRESS", "vol", 15*time.Minute, 0, hit)
		}
	}
}

func meanSD(xs []float64) (float64, float64) {
	var s float64
	for _, x := range xs {
		s += x
	}
	m := s / float64(len(xs))
	var v float64
	for _, x := range xs {
		v += (x - m) * (x - m)
	}
	return m, math.Sqrt(v / float64(len(xs)))
}

func uniqInts(xs []int) []int {
	m := map[int]bool{}
	var out []int
	for _, x := range xs {
		if !m[x] {
			m[x] = true
			out = append(out, x)
		}
	}
	sort.Ints(out)
	return out
}

func (d *Detector) incidents(e *contract.AccessEvent, ip, fp, session string, hit map[string]bool) {
	if d.OnIncident == nil {
		return
	}
	ents := []string{ip, fp, session}
	campaign := "fp:" + e.Client.FPCombo
	if e.Client.FPCombo == "" {
		campaign = ip
	}
	sigs := func() []string {
		out := []string{}
		for s := range hit {
			out = append(out, s)
		}
		sort.Strings(out)
		return out
	}
	has := func(s string) bool {
		for _, x := range e.LocalSignals {
			if x == s {
				return true
			}
		}
		return hit[s]
	}
	switch {
	case has("SIG-CANARY-USE"):
		d.OnIncident(IncidentHint{CampaignKey: "canary:" + campaign, Title: "Canary credential reused", Severity: "critical", AdversaryClass: classify(hit, e),
			Entities: ents, Signals: append(sigs(), "SIG-CANARY-USE"), Confidence: 0.99, EventID: e.EventID})
		return
	}
	for _, f := range e.EgressFindings {
		if f.FindingType == "canary_echo" || f.FindingType == "secret" {
			sev := "high"
			if f.FindingType == "canary_echo" {
				sev = "critical"
			}
			d.OnIncident(IncidentHint{CampaignKey: "egress:" + f.DetectorID + ":" + e.RouteID, Title: "Egress " + f.FindingType + " on route " + e.RouteID,
				Severity: sev, Entities: ents, Signals: []string{f.DetectorID}, Confidence: 0.9, EventID: e.EventID})
		}
	}
	if has("SIG-HONEY-HIT") || has("SIG-HIDDEN-LINK") {
		d.OnIncident(IncidentHint{CampaignKey: "recon:" + campaign, Title: "Reconnaissance: honeytoken touched", Severity: "medium", AdversaryClass: classify(hit, e),
			Entities: ents, Signals: append(sigs(), "SIG-HONEY-HIT"), Confidence: 0.95, EventID: e.EventID})
		return
	}
	sc := 0
	for _, k := range ents {
		if k != "" {
			if s, _ := d.Risk.Score(k); s > sc {
				sc = s
			}
		}
	}
	if sc >= 60 {
		sev := "medium"
		if sc >= 80 {
			sev = "high"
		}
		d.OnIncident(IncidentHint{CampaignKey: "recon:" + campaign, Title: "Automated reconnaissance / abuse", Severity: sev, AdversaryClass: classify(hit, e),
			Entities: ents, Signals: sigs(), Confidence: float64(sc) / 100, EventID: e.EventID})
	}
}

// classify maps signals to adversary classes of §1.1.
func classify(hit map[string]bool, e *contract.AccessEvent) string {
	switch {
	case hit["SIG-FP-PROPAGATED"]:
		return "A2"
	case hit["SIG-ID-ENUM"]:
		return "A4"
	case hit["SIG-DOC-THEN-PROBE"] || hit["SIG-TIMING-AGENT"] || hit["SIG-HIDDEN-LINK"]:
		return "A3"
	case hit["SIG-404-BURST"] || hit["SIG-UNMATCHED-DIVERSITY"] || e.Client.UAFamily == "scanner":
		return "A1"
	case hit["SIG-PARAM-FUZZ"]:
		return "A5"
	}
	return ""
}

// RiskUpdates returns feed risk entries for entities whose score moved
// meaningfully since the last publish.
func (d *Detector) RiskUpdates(minScore int) []contract.FeedEntry {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []contract.FeedEntry
	for k := range d.pending {
		sc, sigs := d.Risk.Score(k)
		prev := d.lastPub[k]
		if sc >= minScore && (sc-prev >= 10 || prev-sc >= 15 || prev == 0) {
			out = append(out, contract.FeedEntry{Kind: "risk", EntityKey: k, Score: sc, Signals: sigs, TTLSeconds: 900,
				ReasonCode: "BEHAVIOR", Source: "behavior-detector", Tier: "T1"})
			d.lastPub[k] = sc
		}
		delete(d.pending, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EntityKey < out[j].EntityKey })
	return out
}

// GC trims idle windows.
func (d *Detector) GC() {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	for k, w := range d.wins {
		if len(w.recs) == 0 || now.Sub(w.recs[len(w.recs)-1].t) > 15*time.Minute {
			delete(d.wins, k)
		}
	}
	for k, sc := range d.lastPub {
		if s, _ := d.Risk.Score(k); s < 5 && sc > 0 {
			delete(d.lastPub, k)
		}
	}
	d.Risk.Sweep()
}
