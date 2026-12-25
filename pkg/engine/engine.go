// Package engine is the node-local decision engine (§4, §5.3, §8). It is
// embedded in the Caddy adapter (in-process) and in the decision-service
// DaemonSet (for Envoy ext_authz). It never calls an LLM or the network.
package engine

import (
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/deception"
	"aegismesh.local/aegismesh/pkg/egress"
	"aegismesh.local/aegismesh/pkg/feed"
	"aegismesh.local/aegismesh/pkg/fingerprint"
	"aegismesh.local/aegismesh/pkg/pathnorm"
	"aegismesh.local/aegismesh/pkg/policy"
	"aegismesh.local/aegismesh/pkg/pseudo"
	"aegismesh.local/aegismesh/pkg/risk"
)

// Options configure an engine instance.
type Options struct {
	GatewayID      string
	LabMode        bool     // honor X-Aegis-Lab-Label (attack lab only)
	SessionCookies []string // cookie names carrying a session id
}

var DefaultSessionCookies = []string{"session", "sid", "sessionid", "jsessionid", "phpsessid", "connect.sid", "_session", "am_session"}

// state is an immutable view built from one snapshot.
type state struct {
	snap      *policy.Snapshot
	comp      *policy.Compiled
	matchers  map[string]*pathnorm.Matcher
	apps      map[string]policy.AppSpec
	probes    *pathnorm.ProbeSet
	honey     map[string]policy.Honeytoken // lower(path) -> token
	robots    []string
	hidden    []string
	comments  []string
	pseudo    *pseudo.Pseudonymizer
	canary    *deception.Canary
	agents    []agentEntry
	allowNets []*net.IPNet
	allowKeys map[string]bool
	trusted   []*net.IPNet
	labPrefix string
	egress    *egress.Inspector
}

type agentEntry struct {
	policy.VerifiedAgent
	nets []*net.IPNet
}

type Engine struct {
	opts     Options
	st       atomic.Pointer[state]
	Local    *risk.Store
	Feed     *feed.NodeStore
	Deceiver *deception.Responder
	limiter  *Limiter
	counters *statusCounters
	fpBase   *fpBaseline
	ids      *idTracker
	notFound sync.Map // app -> *NotFoundProfile
	Stats    Stats
}

type Stats struct {
	Requests, Denied, Deceived, Tarpitted, RateLimited, Challenged, HoneyHits, CanaryHits atomic.Int64
}

func New(opts Options) *Engine {
	if len(opts.SessionCookies) == 0 {
		opts.SessionCookies = DefaultSessionCookies
	}
	return &Engine{
		opts:     opts,
		Local:    risk.NewStore(0),
		Feed:     feed.NewNodeStore(nil),
		limiter:  NewLimiter(),
		counters: newStatusCounters(),
		fpBase:   newFPBaseline(),
		ids:      newIDTracker(),
	}
}

// Load installs a verified snapshot. The caller verifies the signature.
func (e *Engine) Load(snap *policy.Snapshot) error {
	b := snap.Body
	comp, err := policy.Compile(b.Policy)
	if err != nil {
		return fmt.Errorf("compile snapshot %s: %w", b.Version, err)
	}
	st := &state{
		snap: snap, comp: comp,
		matchers: map[string]*pathnorm.Matcher{}, apps: b.Apps,
		honey: map[string]policy.Honeytoken{}, allowKeys: map[string]bool{},
		pseudo:    pseudo.New(b.PseudoKey, b.PseudoPrevKey),
		canary:    deception.NewCanary(b.CanarySecret),
		labPrefix: b.Policy.Deception.LabyrinthPrefix,
	}
	if st.labPrefix == "" {
		st.labPrefix = "/internal-archive"
	}
	for id, a := range b.Apps {
		st.matchers[id] = pathnorm.NewMatcher(a.Routes)
	}
	probes := append([]string{}, pathnorm.DefaultProbeList...)
	probes = append(probes, b.ProbePaths...)
	probes = append(probes, b.Policy.ProbePaths...)
	st.probes = pathnorm.NewProbeSet(probes)
	if b.Policy.Deception.Enabled {
		for _, h := range b.Policy.Deception.Honeytokens {
			st.honey[strings.ToLower(h.Path)] = h
			for _, s := range h.SeededIn {
				switch s {
				case "robots":
					st.robots = append(st.robots, h.Path)
				case "hidden_link":
					st.hidden = append(st.hidden, h.Path)
				case "html_comment":
					st.comments = append(st.comments, h.Path)
				}
			}
		}
		if b.Policy.Deception.HiddenLinks {
			for _, p := range b.Policy.Deception.HiddenLinkPaths {
				if !contains(st.hidden, p) {
					st.hidden = append(st.hidden, p)
				}
			}
		} else {
			st.hidden = nil
		}
		if !b.Policy.Deception.RobotsHints {
			st.robots = nil
		}
	}
	now := time.Now()
	for _, a := range b.VerifiedAgents {
		if !a.ExpiresAt.IsZero() && now.After(a.ExpiresAt) {
			continue
		}
		ae := agentEntry{VerifiedAgent: a}
		for _, c := range a.CIDRs {
			if _, n, err := net.ParseCIDR(c); err == nil {
				ae.nets = append(ae.nets, n)
			}
		}
		st.agents = append(st.agents, ae)
	}
	for _, al := range b.Policy.Allowlist {
		if now.After(al.ExpiresAt) {
			continue
		}
		if _, n, err := net.ParseCIDR(al.Entity); err == nil {
			st.allowNets = append(st.allowNets, n)
		} else {
			st.allowKeys[al.Entity] = true
		}
	}
	for _, c := range b.Policy.TrustedProxies {
		if _, n, err := net.ParseCIDR(c); err == nil {
			st.trusted = append(st.trusted, n)
		}
	}
	st.egress = egress.NewInspector(b.CanarySecret, b.Policy.Egress.CanaryRecords)
	tl := b.Policy.Tarpit
	if e.Deceiver == nil {
		e.Deceiver = deception.NewResponder(st.canary, st.labPrefix, tl.MaxConcurrent, time.Duration(tl.MaxSeconds)*time.Second)
	} else {
		e.Deceiver.Canary = st.canary
		e.Deceiver.LabyrinthPrefix = st.labPrefix
	}
	e.st.Store(st)
	return nil
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// Ready reports whether a snapshot is loaded.
func (e *Engine) Ready() bool { return e.st.Load() != nil }

// PolicyVersion of the loaded snapshot.
func (e *Engine) PolicyVersion() string {
	if s := e.st.Load(); s != nil {
		return s.snap.Body.Version
	}
	return ""
}

func (e *Engine) Snapshot() *policy.Snapshot {
	if s := e.st.Load(); s != nil {
		return s.snap
	}
	return nil
}

// Input is what an adapter knows about a request before proxying it.
type Input struct {
	AppID       string
	Method      string
	Path        string
	RawQuery    string
	Proto       string
	Header      http.Header
	HeaderOrder []string
	RemoteAddr  string // socket peer
	TLSFP       string
	BodySize    int64
	BodyPrefix  []byte // optional, for canary detection
}

// EntityKeys of a request.
type EntityKeys struct {
	IP, Subnet, FP, Session, Subject, APIKey string
}

func (k EntityKeys) List() []string {
	return []string{k.IP, k.Subnet, k.FP, k.Session, k.Subject, k.APIKey}
}

// localTargets: local signals apply to ip and session. They also apply to
// the fingerprint only when it identifies tooling (HTTP library, scanner,
// headless, empty UA, or a UA that claims a browser but lacks its headers)
// and is not common in this node's baseline (§5.1, §18). A mainstream
// browser fingerprint is shared by many people, so it only gets risk through
// the behavior detector's vetted propagation rule. Never subnet/asn.
func (p *Prepared) localTargets() []string {
	if p.FPCommon || !p.FPTooling {
		return []string{p.Keys.IP, p.Keys.Session}
	}
	return []string{p.Keys.IP, p.Keys.FP, p.Keys.Session}
}

// ToolingFingerprint reports whether a UA family identifies tooling rather than a browser.
func ToolingFingerprint(uaFamily string, mismatch bool) bool {
	switch uaFamily {
	case "library", "scanner", "headless", "empty":
		return true
	}
	return mismatch
}

// Prepared is the classified request.
type Prepared struct {
	Req           contract.DecisionRequest
	Route         pathnorm.Route
	Matched       bool
	Honeytoken    *policy.Honeytoken
	Labyrinth     bool
	Robots        bool
	InjectHTML    bool
	Keys          EntityKeys
	Agent         *policy.VerifiedAgent
	AgentInScope  bool
	Egress        *policy.EgressProfile
	CanaryIDs     []uint32
	Allowlisted   bool
	LabLabel      string
	Authenticated bool
	FPCommon      bool // fingerprint is common in the local baseline
	FPTooling     bool // fingerprint identifies tooling, not a browser
	Start         time.Time
	realIP        string
	st            *state
}

func (p *Prepared) RealIP() string { return p.realIP }

// ResolveClientIP walks X-Forwarded-For right to left, skipping trusted proxies (§1.4).
func ResolveClientIP(remoteAddr, xff string, trusted []*net.IPNet) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if !ipIn(host, trusted) || xff == "" {
		return host
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(parts[i])
		if net.ParseIP(ip) == nil {
			return host
		}
		if !ipIn(ip, trusted) || i == 0 {
			return ip
		}
	}
	return host
}

func ipIn(ip string, nets []*net.IPNet) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// Prepare classifies a request and computes local signals (§5.3).
func (e *Engine) Prepare(in Input) *Prepared {
	st := e.st.Load()
	now := time.Now()
	p := &Prepared{Start: now, st: st}
	if st == nil {
		return p
	}
	e.Stats.Requests.Add(1)
	ip := ResolveClientIP(in.RemoteAddr, in.Header.Get("X-Forwarded-For"), st.trusted)
	p.realIP = ip
	ipP, subP := st.pseudo.IP(ip)
	ua := in.Header.Get("User-Agent")
	uaHash := pseudo.Hash(ua)
	uaFam := fingerprint.UAFamily(ua)
	httpFP := fingerprint.HTTPFP(in.Proto, in.Header, in.HeaderOrder)
	fpCombo := pseudo.Hash(in.TLSFP + "|" + httpFP + "|" + uaHash)

	sess := ""
	for _, c := range readCookies(in.Header) {
		if contains(e.opts.SessionCookies, strings.ToLower(c.Name)) && c.Value != "" {
			sess = st.pseudo.Of("session", c.Value)
			break
		}
	}
	subj, apiKey := "", ""
	if a := in.Header.Get("Authorization"); a != "" {
		subj = st.pseudo.Of("subject", a)
		p.Authenticated = true
	}
	if k := in.Header.Get("X-Api-Key"); k != "" {
		apiKey = st.pseudo.Of("apikey", k)
		p.Authenticated = true
	}
	p.Keys = EntityKeys{IP: "ip:" + ipP, Subnet: pre("subnet:", subP), FP: "fp:" + fpCombo, Session: pre("session:", sess), Subject: pre("subject:", subj), APIKey: pre("apikey:", apiKey)}

	appID := in.AppID
	matcher := st.matchers[appID]
	var route pathnorm.Route
	matched := false
	if matcher != nil {
		route, matched = matcher.Match(in.Path)
	}
	norm, lastID := pathnorm.Normalize(in.Path)
	lp := strings.ToLower(strings.TrimSuffix(norm, "/"))
	if lp == "" {
		lp = "/"
	}
	if h, ok := st.honey[lp]; ok {
		hh := h
		p.Honeytoken = &hh
	}
	if lab := strings.ToLower(st.labPrefix); p.Honeytoken == nil && (strings.HasPrefix(lp, lab+"/") || lp == lab) {
		p.Labyrinth = st.snap.Body.Policy.Deception.Enabled
	}
	probe := st.probes.Match(in.Path)
	pathClass := pathnorm.Classify(route, matched, p.Honeytoken != nil || p.Labyrinth, probe && !matched)
	if matched {
		p.Route, p.Matched = route, true
		if route.EgressProfile != "" {
			if ep, ok := st.snap.Body.Policy.Egress.Profiles[route.EgressProfile]; ok {
				p.Egress = &ep
			}
		}
	}
	p.Robots = lp == "/robots.txt" && len(st.robots) > 0
	p.InjectHTML = (len(st.hidden) > 0 || len(st.comments) > 0) && matched && (route.Class == "public" || route.Class == "")

	// Verified agents (§9).
	if va := e.matchAgent(st, ip, in.Header); va != nil {
		p.Agent = va
		p.AgentInScope = contains(va.AllowedRoutes, "*") || contains(va.AllowedRoutes, route.ID)
	}
	// Allowlist.
	if ipIn(ip, st.allowNets) {
		p.Allowlisted = true
	}
	for _, k := range p.Keys.List() {
		if st.allowKeys[k] {
			p.Allowlisted = true
		}
	}
	if e.opts.LabMode {
		p.LabLabel = in.Header.Get("X-Aegis-Lab-Label")
	}

	// Canary credential reuse anywhere in headers / query / body prefix.
	scan := in.RawQuery + "\n" + in.Header.Get("Authorization") + "\n" + in.Header.Get("X-Api-Key") + "\n" + in.Header.Get("Cookie")
	if len(in.BodyPrefix) > 0 {
		scan += "\n" + string(in.BodyPrefix)
	}
	p.CanaryIDs = st.canary.Find(scan)

	p.Req = contract.DecisionRequest{
		SchemaVersion: contract.SchemaVersion,
		RequestID:     newRequestID(),
		GatewayID:     e.opts.GatewayID,
		AppID:         appID,
		RouteID:       route.ID,
		RouteMatched:  matched,
		RouteClass:    route.Class,
		PathNormHash:  pathnorm.NormHash(norm),
		PathClass:     pathClass,
		Timestamp:     now.UTC(),
		Client: contract.Client{IP: ip, IPPseudo: ipP, SubnetPseudo: subP, UserAgentHash: uaHash, UAFamily: uaFam,
			TLSFP: in.TLSFP, HTTPFP: httpFP},
		Request: contract.Request{Method: in.Method, Path: in.Path, PathTemplate: templateOf(route, matched, norm), Query: in.RawQuery,
			ContentType: in.Header.Get("Content-Type"), BodySize: in.BodySize, HTTPVersion: in.Proto, ResourceID: lastID},
		Identity:      contract.Identity{SubjectHash: subj, SessionHash: sess, APIKeyID: apiKey},
		WAF:           contract.WAF{MatchedRuleIDs: []string{}},
		LocalRisk:     contract.LocalRisk{Signals: []string{}},
		PolicyVersion: st.snap.Body.Version,
		FeedVersion:   fmt.Sprint(e.Feed.Seq()),
	}
	if p.Agent != nil {
		p.Req.Client.VerifiedAgentID = p.Agent.ID
	}
	ipScore, _ := e.Local.Score(p.Keys.IP)
	p.FPCommon = e.fpBase.observe(p.Keys.FP, p.Keys.IP, ipScore < 20)
	p.FPTooling = ToolingFingerprint(uaFam, fingerprint.Mismatch(uaFam, in.Header))
	e.localSignals(p, st, in, uaFam, probe)
	return p
}

func pre(prefix, v string) string {
	if v == "" {
		return ""
	}
	return prefix + v
}

func templateOf(r pathnorm.Route, matched bool, norm string) string {
	if matched {
		return r.PathTemplate
	}
	return "" // unmatched paths are only carried as path_norm_hash
}

func readCookies(h http.Header) []*http.Cookie {
	r := http.Request{Header: http.Header{"Cookie": h.Values("Cookie")}}
	return r.Cookies()
}

func (e *Engine) matchAgent(st *state, ip string, h http.Header) *policy.VerifiedAgent {
	key := h.Get("X-Aegis-Agent-Key")
	keyHash := ""
	if key != "" {
		keyHash = sha256Hex(key)
	}
	for i := range st.agents {
		a := &st.agents[i]
		switch a.Method {
		case "api_key":
			if keyHash != "" && a.KeyHash == keyHash {
				return &a.VerifiedAgent
			}
		case "cidr":
			if ipIn(ip, a.nets) {
				return &a.VerifiedAgent
			}
		}
	}
	return nil
}

// localSignals computes the cheap synchronous signals (§5.3).
func (e *Engine) localSignals(p *Prepared, st *state, in Input, uaFam string, probe bool) {
	w := st.comp.Weights
	var sigs []string
	add := func(sig, dedup string, ttl time.Duration, cap int) {
		sigs = append(sigs, sig)
		for _, k := range p.localTargets() {
			e.Local.AddCapped(k, sig, w[sig], dedup, ttl, cap)
		}
	}
	behavioral := p.Agent == nil || !p.AgentInScope
	if len(p.CanaryIDs) > 0 {
		e.Stats.CanaryHits.Add(1)
		add("SIG-CANARY-USE", fmt.Sprint("canary:", p.CanaryIDs[0]), time.Hour, 0)
	}
	if p.Honeytoken != nil || p.Labyrinth {
		// Verified agents touching honeytokens still raise the signal (§9).
		e.Stats.HoneyHits.Add(1)
		if p.Honeytoken != nil && contains(p.Honeytoken.SeededIn, "hidden_link") {
			add("SIG-HIDDEN-LINK", "hidden:"+p.Req.PathNormHash, 10*time.Minute, 0)
		} else {
			add("SIG-HONEY-HIT", "honey", 10*time.Minute, 0)
		}
	}
	if !behavioral {
		p.Req.LocalRisk.Signals = sigs
		return
	}
	if probe && !p.Matched && p.Honeytoken == nil {
		add("SIG-SENSITIVE-PROBE", "probe:"+p.Req.PathNormHash, 5*time.Minute, 45)
	}
	if uaFam == "scanner" {
		add("SIG-SCANNER-UA", "scanner-ua", time.Hour, 0)
	}
	if fingerprint.Mismatch(uaFam, in.Header) {
		add("SIG-FP-MISMATCH", "fpm", time.Hour, 0)
	}
	if p.Matched && p.Req.Request.ResourceID != "" && p.Route.Class == "api" {
		who := firstNonEmpty(p.Keys.Subject, p.Keys.APIKey, p.Keys.Session, p.Keys.IP)
		if e.ids.add(who+"|"+p.Route.ID, p.Req.Request.ResourceID) {
			add("SIG-ID-ENUM", "enum:"+p.Route.ID, 10*time.Minute, 0)
			if p.Keys.Subject != "" {
				e.Local.Add(p.Keys.Subject, "SIG-ID-ENUM", w["SIG-ID-ENUM"], "enum:"+p.Route.ID, 10*time.Minute)
			}
		}
	}
	if e.counters.burst(p.Keys.IP) {
		add("SIG-404-BURST", "404burst", time.Minute, 0)
	}
	p.Req.LocalRisk.Signals = sigs
}

// AddWAF records WAF results computed by the adapter and derives SIG-WAF-ANOMALY.
func (e *Engine) AddWAF(p *Prepared, ruleIDs []string, anomaly int, interrupted bool) {
	if p.st == nil {
		return
	}
	p.Req.WAF = contract.WAF{MatchedRuleIDs: ruleIDs, AnomalyScore: anomaly, Interrupted: interrupted}
	if ruleIDs == nil {
		p.Req.WAF.MatchedRuleIDs = []string{}
	}
	if anomaly >= 5 && (p.Agent == nil || !p.AgentInScope) {
		sig := "SIG-WAF-ANOMALY"
		p.Req.LocalRisk.Signals = append(p.Req.LocalRisk.Signals, sig)
		// Dedup per endpoint and rule family, so a second payload family on the
		// same endpoint counts but retries of one payload do not.
		fams := map[string]bool{}
		for _, id := range ruleIDs {
			if len(id) >= 3 {
				fams[id[:3]] = true
			}
		}
		famList := make([]string, 0, len(fams))
		for f := range fams {
			famList = append(famList, f)
		}
		sort.Strings(famList)
		dedup := "waf:" + p.Req.PathNormHash + ":" + strings.Join(famList, ",")
		w := p.st.comp.Weights[sig]
		if anomaly >= 15 { // several critical CRS rules at once
			w += w / 2
		}
		for _, k := range p.localTargets() {
			e.Local.AddCapped(k, sig, w, dedup, 5*time.Minute, 60)
		}
	}
}

// riskContext merges local and feed risk for the request's entities.
func (e *Engine) riskContext(p *Prepared) (map[string]int64, []string, *contract.FeedEntry) {
	best, feedScores, _ := e.Feed.Lookup(p.Keys.List())
	_, _, feedSigs := e.Feed.Lookup([]string{p.Keys.IP, p.Keys.FP, p.Keys.Session, p.Keys.Subject, p.Keys.APIKey})
	r := map[string]int64{"ip": 0, "subnet": 0, "fp_combo": 0, "session": 0, "subject": 0, "api_key": 0, "max": 0}
	sigSet := map[string]bool{}
	for _, s := range p.Req.LocalRisk.Signals {
		sigSet[s] = true
	}
	for _, s := range feedSigs {
		sigSet[s] = true
	}
	pairs := []struct{ name, key string }{{"ip", p.Keys.IP}, {"subnet", p.Keys.Subnet}, {"fp_combo", p.Keys.FP}, {"session", p.Keys.Session}, {"subject", p.Keys.Subject}, {"api_key", p.Keys.APIKey}}
	for _, kv := range pairs {
		if kv.key == "" {
			continue
		}
		local, lsigs := e.Local.Score(kv.key)
		if kv.name == "fp_combo" && (p.FPCommon || !p.FPTooling) {
			local, lsigs = 0, nil // common fingerprint: only detector-vetted feed risk counts
		}
		v := local
		if f := feedScores[kv.key]; f > v {
			v = f
		}
		r[kv.name] = int64(v)
		// Subnet risk is exposed as risk.subnet only: NAT/CGNAT/offices share
		// a /24, so it must not raise risk.max or leak signals to neighbours.
		if kv.name == "subnet" {
			continue
		}
		for _, s := range lsigs {
			sigSet[s] = true
		}
		if int64(v) > r["max"] {
			r["max"] = int64(v)
		}
	}
	sigs := make([]string, 0, len(sigSet))
	for s := range sigSet {
		sigs = append(sigs, s)
	}
	sort.Strings(sigs)
	return r, sigs, best
}

func (e *Engine) activation(p *Prepared, riskCtx map[string]int64, sigs []string) policy.Activation {
	a := policy.BaseActivation()
	a["signals"] = sigs
	a["risk"] = riskCtx
	a["client"] = map[string]any{"verified_agent": p.Agent != nil && p.AgentInScope, "ua_family": p.Req.Client.UAFamily,
		"asn": int64(p.Req.Client.ASN), "geo": p.Req.Client.Geo, "hosting": false}
	a["route"] = map[string]any{"id": p.Route.ID, "class": routeClass(p), "matched": p.Matched}
	a["request"] = map[string]any{"method": p.Req.Request.Method, "path_class": p.Req.PathClass, "http_version": p.Req.Request.HTTPVersion, "body_size": p.Req.Request.BodySize}
	ruleIDs := p.Req.WAF.MatchedRuleIDs
	if ruleIDs == nil {
		ruleIDs = []string{}
	}
	a["waf"] = map[string]any{"anomaly_score": int64(p.Req.WAF.AnomalyScore), "rule_ids": ruleIDs, "interrupted": p.Req.WAF.Interrupted}
	a["identity"] = map[string]any{"authenticated": p.Authenticated, "has_session": p.Keys.Session != ""}
	return a
}

func routeClass(p *Prepared) string {
	if p.Matched {
		return p.Route.Class
	}
	return "unmatched"
}

// Decide evaluates feed + rules + mode for a prepared request.
func (e *Engine) Decide(p *Prepared) contract.DecisionResponse {
	st := p.st
	if st == nil {
		return contract.DecisionResponse{Decision: contract.Allow, ReasonCode: "NO_POLICY", FailMode: "open"}
	}
	riskCtx, sigs, feedBest := e.riskContext(p)
	act := e.activation(p, riskCtx, sigs)
	resp := contract.DecisionResponse{
		Decision: contract.Allow, ReasonCode: "OK", PolicyVersion: st.snap.Body.Version,
		Signals: sigs, RiskScore: int(riskCtx["max"]), FailMode: st.comp.FailModeFor(act),
	}
	mode := st.comp.ModeFor(p.Route.ID, routeClass(p))
	if p.Route.FailMode != "" {
		resp.FailMode = p.Route.FailMode
	}

	// 1. Allowlist wins over everything except canary reuse.
	if p.Allowlisted && len(p.CanaryIDs) == 0 {
		resp.ReasonCode = "ALLOWLIST"
		resp.Mode = mode
		return resp
	}

	intended := contract.Allow
	var rule *policy.CompiledRule
	// 2. Rules.
	matches, _ := st.comp.Evaluate(act)
	if len(matches) > 0 {
		r := matches[0].Rule
		rule = &r
		intended = r.Action.Decision
		resp.RuleID = r.ID
		resp.ReasonCode = r.ID
		resp.TTLSeconds = r.Action.TTL
		applyAction(&resp, r.Action, st)
	}
	// 3. Feed decision (entity-level), if stricter.
	if feedBest != nil && feedBest.Action.Severity() > intended.Severity() {
		intended = feedBest.Action
		rule = nil
		resp.RuleID = ""
		resp.ReasonCode = "FEED:" + feedBest.ReasonCode
		resp.TTLSeconds = int(time.Until(feedBest.ExpiresAt).Seconds())
		resp.Tarpit, resp.Deception = feedBest.Tarpit, feedBest.Deception
		applyAction(&resp, policy.Action{Decision: feedBest.Action, DelayMS: 2000, Bundle: "labyrinth-v1", Requests: 30, WindowSeconds: 60}, st)
		if feedBest.Tarpit != nil {
			resp.Tarpit = feedBest.Tarpit
		}
	}
	// 4. Health routes are never blocked unless a rule opts in.
	if routeClass(p) == "health" && intended.Severity() >= contract.Tarpit.Severity() && (rule == nil || !rule.AllowHealth) {
		intended = contract.LogOnly
		resp.ReasonCode += "|HEALTH_GUARD"
	}
	// 5. Verified agents: quota; authorized scanners are observe-only.
	if p.Agent != nil && p.AgentInScope && intended == contract.Allow && p.Agent.Quota > 0 {
		if !e.limiter.Allow("agent:"+p.Agent.ID, p.Agent.Quota, time.Minute) {
			intended = contract.RateLimit
			resp.ReasonCode = "AGENT_QUOTA"
			resp.RateLimit = &contract.RateLimitSpec{Requests: p.Agent.Quota, WindowSeconds: 60}
		}
	}
	if p.Agent != nil && p.Agent.ObserveOnly {
		mode = contract.ModeObserve
	}
	resp.IntendedDecision = intended
	resp.Mode = mode
	if mode == contract.ModeEnforce {
		resp.Decision = intended
	} else if intended != contract.Allow {
		resp.Decision = contract.LogOnly
	}
	if resp.Decision == contract.Allow || resp.Decision == contract.LogOnly {
		resp.Tarpit, resp.Deception, resp.Challenge, resp.RateLimit = nil, nil, nil, nil
	}
	if resp.Decision == contract.RateLimit && resp.RateLimit != nil {
		key := firstNonEmpty(p.Keys.Session, p.Keys.Subject, p.Keys.IP)
		if e.limiter.Allow("rl:"+key, resp.RateLimit.Requests, time.Duration(resp.RateLimit.WindowSeconds)*time.Second) {
			// within the limit: let it through but keep the label
			resp.Decision = contract.Allow
			resp.ReasonCode += "|WITHIN_LIMIT"
		}
	}
	e.count(resp.Decision)
	return resp
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func applyAction(resp *contract.DecisionResponse, a policy.Action, st *state) {
	switch a.Decision {
	case contract.Tarpit:
		d := a.DelayMS
		if d <= 0 {
			d = 2000
		}
		resp.Tarpit = &contract.TarpitSpec{DelayMS: d}
	case contract.Deceive:
		b := a.Bundle
		if b == "" {
			b = "labyrinth-v1"
		}
		resp.Deception = &contract.DeceptionSpec{BundleID: b}
	case contract.RateLimit:
		resp.RateLimit = &contract.RateLimitSpec{Requests: a.Requests, WindowSeconds: a.WindowSeconds}
	case contract.Challenge:
		k := a.Challenge
		if k == "" {
			k = "pow"
		}
		diff := a.Difficulty
		if diff == 0 {
			diff = st.snap.Body.Policy.Challenge.Difficulty
		}
		resp.Challenge = &contract.ChallengeSpec{Kind: k, Difficulty: diff}
	case contract.Deny:
		prof := a.Profile
		if prof == "" {
			prof = st.snap.Body.Policy.ResponseProfiles["deny"]
		}
		resp.ResponseProfile = prof
	}
}

func (e *Engine) count(d contract.Decision) {
	switch d {
	case contract.Deny:
		e.Stats.Denied.Add(1)
	case contract.Deceive:
		e.Stats.Deceived.Add(1)
	case contract.Tarpit:
		e.Stats.Tarpitted.Add(1)
	case contract.RateLimit:
		e.Stats.RateLimited.Add(1)
	case contract.Challenge:
		e.Stats.Challenged.Add(1)
	}
}

// Observe feeds the response status back into local counters (404 burst).
func (e *Engine) Observe(p *Prepared, status int) {
	if p.st == nil {
		return
	}
	e.counters.add(p.Keys.IP, status == 404 || status == 403)
}

// Inspector returns the egress inspector of the current snapshot.
func (e *Engine) Inspector() *egress.Inspector {
	if s := e.st.Load(); s != nil {
		return s.egress
	}
	return nil
}

// Seeds returns the robots hint paths and hidden link/comment paths.
func (e *Engine) Seeds() (robots, hidden, comments []string) {
	if s := e.st.Load(); s != nil {
		return s.robots, s.hidden, s.comments
	}
	return nil, nil, nil
}

// PseudoEntity returns the entity key a canary/honeytoken binds to.
func (p *Prepared) BindEntity() string {
	if p.Keys.Session != "" {
		return p.Keys.Session
	}
	return p.Keys.IP
}

// Event builds the AccessEvent emitted after the response (§4.4).
func (e *Engine) Event(p *Prepared, resp contract.DecisionResponse, status int, bytesOut int64, upstreamMS float64, findings []contract.EgressFinding) contract.AccessEvent {
	ev := contract.AccessEvent{
		SchemaVersion:     contract.SchemaVersion,
		EventID:           newRequestID(),
		RequestID:         p.Req.RequestID,
		Timestamp:         p.Start.UTC(),
		GatewayID:         p.Req.GatewayID,
		AppID:             p.Req.AppID,
		RouteID:           p.Req.RouteID,
		RouteMatched:      p.Req.RouteMatched,
		RouteClass:        p.Req.RouteClass,
		PathNormHash:      p.Req.PathNormHash,
		PathClass:         p.Req.PathClass,
		PathTemplate:      p.Req.Request.PathTemplate,
		ResourceID:        p.Req.Request.ResourceID,
		Method:            p.Req.Request.Method,
		Status:            status,
		BytesOut:          bytesOut,
		LatencyMS:         float64(time.Since(p.Start).Microseconds()) / 1000,
		UpstreamLatencyMS: upstreamMS,
		Client: contract.EventClient{IPPseudo: p.Req.Client.IPPseudo, SubnetPseudo: p.Req.Client.SubnetPseudo, TLSFP: p.Req.Client.TLSFP,
			HTTPFP: p.Req.Client.HTTPFP, UAHash: p.Req.Client.UserAgentHash, UAFamily: p.Req.Client.UAFamily, VerifiedAgentID: p.Req.Client.VerifiedAgentID},
		Identity:         p.Req.Identity,
		Decision:         resp.Decision,
		IntendedDecision: resp.IntendedDecision,
		Mode:             resp.Mode,
		ReasonCode:       resp.ReasonCode,
		RuleID:           resp.RuleID,
		WAFRuleIDs:       p.Req.WAF.MatchedRuleIDs,
		WAFAnomalyScore:  p.Req.WAF.AnomalyScore,
		LocalSignals:     p.Req.LocalRisk.Signals,
		Signals:          resp.Signals,
		RiskScore:        resp.RiskScore,
		Authenticated:    p.Authenticated,
		EgressFindings:   findings,
		SamplingRate:     1,
		PolicyVersion:    p.Req.PolicyVersion,
		LabLabel:         p.LabLabel,
	}
	if ev.WAFRuleIDs == nil {
		ev.WAFRuleIDs = []string{}
	}
	ev.Client.FPCombo = p.FPCombo()
	return ev
}

// FPCombo returns the fp_combo pseudonym (without prefix).
func (p *Prepared) FPCombo() string { return strings.TrimPrefix(p.Keys.FP, "fp:") }
