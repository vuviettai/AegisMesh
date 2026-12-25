package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/deception"
	"aegismesh.local/aegismesh/pkg/engine"
	"aegismesh.local/aegismesh/pkg/policy"
	"aegismesh.local/aegismesh/pkg/store"
)

func (s *Server) routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	m.HandleFunc("GET /metrics", s.metrics)
	m.HandleFunc("GET /api/v1/keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"keys": []map[string]string{{"key_id": s.signer.KeyID, "alg": "Ed25519", "public_key": s.signer.PublicB64()}}})
	})

	// Gateway-facing (gateway token).
	m.HandleFunc("GET /api/v1/gateways/{id}/policy-snapshot", s.gw(s.getSnapshot))
	m.HandleFunc("GET /api/v1/gateways/{id}/decision-feed", s.gw(s.decisionFeed))
	m.HandleFunc("POST /api/v1/gateways/{id}/heartbeat", s.gw(s.heartbeat))
	m.HandleFunc("POST /api/v1/events", s.gw(s.ingest))
	m.HandleFunc("POST /api/v1/decisions", s.gw(s.centralDecision))
	m.HandleFunc("POST /api/v1/deception/canary-callback", s.gw(s.canaryCallback))

	// Management (admin tokens).
	m.HandleFunc("GET /api/v1/gateways", s.admin(s.listGateways))
	m.HandleFunc("GET /api/v1/policies", s.admin(s.listPolicies))
	m.HandleFunc("POST /api/v1/policies", s.admin(s.createPolicy))
	m.HandleFunc("GET /api/v1/policies/{id}", s.admin(s.getPolicy))
	m.HandleFunc("POST /api/v1/policies/{id}/validate", s.admin(s.validatePolicy))
	m.HandleFunc("POST /api/v1/policies/{id}/backtest", s.admin(s.backtestPolicy))
	m.HandleFunc("POST /api/v1/policies/{id}/publish", s.admin(s.publishPolicy))
	m.HandleFunc("POST /api/v1/policies/{id}/rollback", s.admin(s.rollbackPolicy))
	m.HandleFunc("GET /api/v1/entity-decisions", s.admin(s.listDecisions))
	m.HandleFunc("POST /api/v1/entity-decisions", s.admin(s.createDecision))
	m.HandleFunc("DELETE /api/v1/entity-decisions/{id}", s.admin(s.revokeDecision))
	m.HandleFunc("GET /api/v1/feed/status", s.admin(s.feedStatus))
	m.HandleFunc("POST /api/v1/feed/reset", s.admin(s.feedReset))
	m.HandleFunc("GET /api/v1/deception/assets", s.admin(s.deceptionAssets))
	m.HandleFunc("GET /api/v1/verified-agents", s.admin(s.listAgents))
	m.HandleFunc("POST /api/v1/verified-agents", s.admin(s.putAgent))
	m.HandleFunc("PATCH /api/v1/verified-agents/{id}", s.admin(s.putAgent))
	m.HandleFunc("GET /api/v1/incidents", s.admin(s.listIncidents))
	m.HandleFunc("GET /api/v1/incidents/{id}", s.admin(s.getIncident))
	m.HandleFunc("POST /api/v1/incidents/{id}/status", s.admin(s.incidentStatus))
	m.HandleFunc("POST /api/v1/incidents/{id}/actions/propose", s.admin(s.proposeAction))
	m.HandleFunc("GET /api/v1/actions", s.admin(s.listActions))
	m.HandleFunc("POST /api/v1/actions/{id}/approve", s.admin(s.approveAction))
	m.HandleFunc("POST /api/v1/actions/{id}/execute", s.admin(s.executeAction))
	m.HandleFunc("POST /api/v1/actions/{id}/rollback", s.admin(s.rollbackAction))
	m.HandleFunc("GET /api/v1/events", s.admin(s.queryEvents))
	m.HandleFunc("GET /api/v1/stats/funnel", s.admin(s.funnel))
	m.HandleFunc("GET /api/v1/audit", s.admin(s.audit))
	m.HandleFunc("GET /", s.console)
	return m
}

// ---- helpers ----

type actorKey struct{}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string, a ...any) {
	writeJSON(w, code, map[string]string{"error": fmt.Sprintf(msg, a...)})
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	return ""
}

type actorHandler func(w http.ResponseWriter, r *http.Request, actor string)

func (s *Server) admin(h actorHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := bearer(r)
		for t, actor := range s.admins {
			if tok != "" && subtle.ConstantTimeCompare([]byte(t), []byte(tok)) == 1 {
				h(w, r, actor)
				return
			}
		}
		fail(w, 401, "unauthorized")
	}
}

func (s *Server) gw(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.gwToken != "" {
			tok := bearer(r)
			ok := subtle.ConstantTimeCompare([]byte(tok), []byte(s.gwToken)) == 1
			if !ok {
				for t := range s.admins {
					if tok != "" && subtle.ConstantTimeCompare([]byte(t), []byte(tok)) == 1 {
						ok = true
					}
				}
			}
			if !ok {
				fail(w, 401, "unauthorized")
				return
			}
		}
		h(w, r)
	}
}

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(v)
}

func pathID(r *http.Request) (int64, error) { return strconv.ParseInt(r.PathValue("id"), 10, 64) }

// ---- gateway endpoints ----

func (s *Server) getSnapshot(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	b, ver := s.snapJSON, s.snapVer
	s.mu.RUnlock()
	if b == nil {
		fail(w, 404, "no published policy")
		return
	}
	etag := `"` + ver + `"`
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Type", "application/json")
	w.Write(b)
}

// decisionFeed streams signed batches as Server-Sent Events.
func (s *Server) decisionFeed(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		fail(w, 500, "streaming unsupported")
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(200)
	ch, cancel := s.issuer.Subscribe()
	defer cancel()
	send := func(b contract.FeedBatch) {
		j, _ := json.Marshal(b)
		fmt.Fprintf(w, "data: %s\n\n", j)
		fl.Flush()
	}
	send(s.issuer.Since(since))
	ka := time.NewTicker(15 * time.Second)
	defer ka.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case b := <-ch:
			send(b)
		case <-ka.C:
			fmt.Fprint(w, ": keepalive\n\n")
			fl.Flush()
		}
	}
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AdapterType   string          `json:"adapter_type"`
		Version       string          `json:"version"`
		PolicyVersion string          `json:"policy_version"`
		FeedVersion   string          `json:"feed_version"`
		Stats         json.RawMessage `json:"stats"`
	}
	if err := readJSON(r, &body); err != nil {
		fail(w, 400, "bad json")
		return
	}
	if body.Stats == nil {
		body.Stats = json.RawMessage("{}")
	}
	s.st.Heartbeat(store.Gateway{ID: r.PathValue("id"), AdapterType: body.AdapterType, Version: body.Version,
		PolicyVersion: body.PolicyVersion, FeedVersion: body.FeedVersion, Stats: body.Stats})
	writeJSON(w, 200, map[string]any{"ok": true, "policy_version": s.snapVer, "feed_version": s.issuer.Seq()})
}

// ingest validates, redacts and stores events, then feeds the detector.
func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Events []contract.AccessEvent `json:"events"`
	}
	if err := readJSON(r, &body); err != nil {
		fail(w, 400, "bad json: %v", err)
		return
	}
	valid := body.Events[:0]
	rejected := 0
	for _, e := range body.Events {
		if e.SchemaVersion != contract.SchemaVersion || e.EventID == "" || e.Timestamp.IsZero() {
			rejected++
			continue
		}
		// Defense in depth: events must never carry raw IPs or secrets.
		e.Client.IPPseudo = clip(e.Client.IPPseudo, 64)
		if len(e.LocalSignals) > 32 {
			e.LocalSignals = e.LocalSignals[:32]
		}
		valid = append(valid, e)
	}
	if err := s.st.InsertEvents(valid); err != nil {
		fail(w, 500, "store: %v", err)
		return
	}
	for _, e := range valid {
		select {
		case s.events <- e:
			s.ingested++
		default:
			s.dropped++
		}
	}
	writeJSON(w, 202, map[string]int{"accepted": len(valid), "rejected": rejected})
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// centralDecision serves the centralized decision path (§13 POST /decisions).
// The node-local decision service is the primary path; this exists for
// adapters that cannot run one.
func (s *Server) centralDecision(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AppID      string            `json:"app_id"`
		Method     string            `json:"method"`
		Path       string            `json:"path"`
		Query      string            `json:"query"`
		Proto      string            `json:"proto"`
		Headers    map[string]string `json:"headers"`
		RemoteAddr string            `json:"remote_addr"`
	}
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, "bad json")
		return
	}
	h := http.Header{}
	for k, v := range in.Headers {
		h.Set(k, v)
	}
	p := s.central.Prepare(engine.Input{AppID: in.AppID, Method: in.Method, Path: in.Path, RawQuery: in.Query, Proto: in.Proto, Header: h, RemoteAddr: in.RemoteAddr})
	writeJSON(w, 200, s.central.Decide(p))
}

func (s *Server) canaryCallback(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token   string `json:"token"`
		Context string `json:"context"`
	}
	if err := readJSON(r, &in); err != nil || in.Token == "" {
		fail(w, 400, "token required")
		return
	}
	snap := s.central.Snapshot()
	if snap == nil {
		fail(w, 503, "no policy")
		return
	}
	ids := deception.NewCanary(snap.Body.CanarySecret).Find(in.Token)
	if len(ids) == 0 {
		writeJSON(w, 200, map[string]any{"canary": false})
		return
	}
	id, _, _ := s.st.UpsertIncident(store.Incident{Title: "Canary credential used outside the gateway", Severity: "critical",
		CampaignKey: fmt.Sprintf("canary-ext:%d", ids[0]), Signals: []string{"SIG-CANARY-USE"}, Confidence: 0.99, EventCount: 1})
	s.st.AddEvidence(id, "canary_callback", clip(in.Context, 200), "")
	s.st.Audit("canary-callback", "incident.open", fmt.Sprint(id), map[string]any{"canary_id": ids[0]})
	writeJSON(w, 200, map[string]any{"canary": true, "incident_id": id})
}

// ---- policies ----

func (s *Server) listGateways(w http.ResponseWriter, r *http.Request, _ string) {
	g, _ := s.st.Gateways()
	writeJSON(w, 200, map[string]any{"items": g})
}

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request, _ string) {
	p, err := s.st.ListPolicies()
	if err != nil {
		fail(w, 500, "%v", err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": p, "current_snapshot": s.snapVer})
}

// createPolicy accepts a YAML bundle (Content-Type application/yaml) or JSON {"document": "..."}.
func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request, actor string) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	doc := string(b)
	if strings.Contains(r.Header.Get("Content-Type"), "json") {
		var in struct {
			Document string `json:"document"`
		}
		if json.Unmarshal(b, &in) != nil {
			fail(w, 400, "bad json")
			return
		}
		doc = in.Document
	}
	bd, err := policy.ParseYAML([]byte(doc))
	if err != nil || len(bd.Policies) != 1 {
		fail(w, 400, "document must be a YAML bundle with one SecurityPolicy: %v", err)
		return
	}
	ver := fmt.Sprintf("%s-%s", bd.Policies[0].Metadata.Name, time.Now().UTC().Format("20060102T150405"))
	id, err := s.st.CreatePolicy(bd.Policies[0].Metadata.Name, ver, doc, actor)
	if err != nil {
		fail(w, 500, "%v", err)
		return
	}
	s.st.Audit(actor, "policy.create", fmt.Sprint(id), map[string]string{"version": ver})
	writeJSON(w, 201, map[string]any{"id": id, "version": ver, "status": "draft"})
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request, _ string) {
	id, _ := pathID(r)
	p, err := s.st.GetPolicy(id)
	if err != nil {
		fail(w, 404, "not found")
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) validateRow(row store.PolicyRow) []string {
	bd, err := policy.ParseYAML([]byte(row.Document))
	if err != nil {
		return []string{err.Error()}
	}
	if len(bd.Policies) != 1 {
		return []string{"bundle must contain exactly one SecurityPolicy"}
	}
	var apps []policy.AppSpec
	for _, a := range bd.Apps {
		apps = append(apps, a.Spec)
	}
	return policy.Validate(bd.Policies[0], apps, time.Now())
}

func (s *Server) validatePolicy(w http.ResponseWriter, r *http.Request, actor string) {
	id, _ := pathID(r)
	row, err := s.st.GetPolicy(id)
	if err != nil {
		fail(w, 404, "not found")
		return
	}
	errs := s.validateRow(row)
	if len(errs) == 0 && row.Status == "draft" {
		s.st.SetPolicyStatus(id, "validated")
	}
	writeJSON(w, 200, map[string]any{"valid": len(errs) == 0, "errors": errs})
}

func (s *Server) backtestPolicy(w http.ResponseWriter, r *http.Request, actor string) {
	id, _ := pathID(r)
	row, err := s.st.GetPolicy(id)
	if err != nil {
		fail(w, 404, "not found")
		return
	}
	hours := 24
	if v := r.URL.Query().Get("hours"); v != "" {
		hours = atoi(v)
	}
	rep, err := s.backtest(row, time.Duration(hours)*time.Hour)
	if err != nil {
		fail(w, 400, "%v", err)
		return
	}
	run, _ := s.st.SaveBacktest(row.Version, fmt.Sprintf("last %dh", hours), rep.Hits, rep.EstFalsePositives, rep)
	s.st.SetBacktest(id, run)
	rep.RunID = run
	s.st.Audit(actor, "policy.backtest", fmt.Sprint(id), map[string]any{"run": run, "hits": rep.Hits, "est_fp": rep.EstFalsePositives})
	writeJSON(w, 200, rep)
}

// publishPolicy is a T2 action: it requires a backtest and a second person
// (the publisher must differ from the author) unless AEGIS_SINGLE_ADMIN=1.
func (s *Server) publishPolicy(w http.ResponseWriter, r *http.Request, actor string) {
	id, _ := pathID(r)
	row, err := s.st.GetPolicy(id)
	if err != nil {
		fail(w, 404, "not found")
		return
	}
	if row.Status == "published" {
		fail(w, 409, "already published")
		return
	}
	if errs := s.validateRow(row); len(errs) > 0 {
		writeJSON(w, 422, map[string]any{"error": "validation failed", "errors": errs})
		return
	}
	if row.BacktestRunID == nil {
		fail(w, 412, "backtest required before publish (POST /api/v1/policies/%d/backtest)", id)
		return
	}
	if row.CreatedBy == actor && !s.single {
		fail(w, 403, "two-person rule: policy author %q cannot publish it", actor)
		return
	}
	snap, err := s.publish(row, actor)
	if err != nil {
		fail(w, 500, "%v", err)
		return
	}
	writeJSON(w, 200, map[string]any{"published": true, "snapshot_version": snap.Body.Version, "key_id": snap.KeyID})
}

// rollbackPolicy republishes a previously published (superseded) policy.
func (s *Server) rollbackPolicy(w http.ResponseWriter, r *http.Request, actor string) {
	id, _ := pathID(r)
	row, err := s.st.GetPolicy(id)
	if err != nil {
		fail(w, 404, "not found")
		return
	}
	if row.Status != "superseded" {
		fail(w, 409, "can only roll back to a previously published policy (status=%s)", row.Status)
		return
	}
	snap, err := s.publish(row, actor)
	if err != nil {
		fail(w, 500, "%v", err)
		return
	}
	s.st.Audit(actor, "policy.rollback", fmt.Sprint(id), map[string]string{"snapshot": snap.Body.Version})
	writeJSON(w, 200, map[string]any{"rolled_back_to": row.Version, "snapshot_version": snap.Body.Version})
}

// ---- entity decisions ----

func (s *Server) listDecisions(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	items, err := s.st.Decisions(q.Get("entity_key"), q.Get("live") != "false", 200)
	if err != nil {
		fail(w, 500, "%v", err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) createDecision(w http.ResponseWriter, r *http.Request, actor string) {
	var in contract.FeedEntry
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, "bad json")
		return
	}
	in.Kind, in.Source = "decision", "admin"
	if in.Tier == "" {
		in.Tier = "T1"
	}
	if in.Tier != "T1" {
		fail(w, 400, "direct entity decisions are T1 only; broad (T2) actions go through incidents/actions with approval")
		return
	}
	if in.ReasonCode == "" {
		in.ReasonCode = "MANUAL"
	}
	out, err := s.issuer.Issue(in)
	if err != nil {
		fail(w, 422, "%v", err)
		return
	}
	s.st.Audit(actor, "entity_decision.create", out[0].EntityKey, out[0])
	writeJSON(w, 201, out[0])
}

// revokeDecision removes a decision (false-positive unblock / break-glass).
func (s *Server) revokeDecision(w http.ResponseWriter, r *http.Request, actor string) {
	id := r.PathValue("id")
	e, err := s.st.FeedEntry(id)
	if err != nil || e.Kind != "decision" {
		fail(w, 404, "decision not found")
		return
	}
	out, err := s.issuer.Issue(contract.FeedEntry{Kind: "revoke", EntityKey: e.EntityKey, RevokesID: id, TTLSeconds: max(60, int(time.Until(e.ExpiresAt).Seconds())+60),
		ReasonCode: "REVOKED:" + clip(r.URL.Query().Get("reason"), 80), Source: "admin", Tier: "T1"})
	if err != nil {
		fail(w, 422, "%v", err)
		return
	}
	s.st.Audit(actor, "entity_decision.revoke", e.EntityKey, map[string]string{"decision": id, "reason": r.URL.Query().Get("reason")})
	writeJSON(w, 200, out[0])
}

func (s *Server) feedStatus(w http.ResponseWriter, r *http.Request, _ string) {
	active := s.issuer.Active()
	byKind := map[string]int{}
	for _, e := range active {
		byKind[e.Kind]++
	}
	writeJSON(w, 200, map[string]any{"seq": s.issuer.Seq(), "tripped": s.issuer.Tripped(), "active": byKind})
}

func (s *Server) feedReset(w http.ResponseWriter, r *http.Request, actor string) {
	s.issuer.Reset()
	s.st.Audit(actor, "feed.reset", "decision-feed", nil)
	writeJSON(w, 200, map[string]bool{"reset": true})
}

func (s *Server) deceptionAssets(w http.ResponseWriter, r *http.Request, _ string) {
	snap := s.central.Snapshot()
	if snap == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}})
		return
	}
	d := snap.Body.Policy.Deception
	writeJSON(w, 200, map[string]any{"enabled": d.Enabled, "honeytokens": d.Honeytokens, "hidden_link_paths": d.HiddenLinkPaths,
		"labyrinth_prefix": d.LabyrinthPrefix, "bundles": d.Bundles, "canary_records": len(snap.Body.Policy.Egress.CanaryRecords)})
}

// ---- verified agents ----

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request, _ string) {
	writeJSON(w, 200, map[string]any{"items": s.agents()})
}

func (s *Server) putAgent(w http.ResponseWriter, r *http.Request, actor string) {
	var a policy.VerifiedAgent
	if err := readJSON(r, &a); err != nil {
		fail(w, 400, "bad json")
		return
	}
	if id := r.PathValue("id"); id != "" {
		a.ID = id
	}
	switch {
	case a.ID == "" || a.Owner == "":
		fail(w, 400, "id and owner required")
		return
	case a.ExpiresAt.IsZero() || time.Until(a.ExpiresAt) > 366*24*time.Hour:
		fail(w, 400, "expires_at required, at most one year")
		return
	case a.Method != "api_key" && a.Method != "cidr":
		fail(w, 400, "method must be api_key or cidr (mtls/rdns: roadmap)")
		return
	}
	if a.Method == "api_key" && a.KeyHash == "" {
		if k := r.URL.Query().Get("key"); k != "" {
			a.KeyHash = engine.SHA256Hex(k)
		} else {
			fail(w, 400, "key_hash required")
			return
		}
	}
	b, _ := json.Marshal(a)
	if err := s.st.PutAgent(a.ID, b); err != nil {
		fail(w, 500, "%v", err)
		return
	}
	s.st.Audit(actor, "verified_agent.put", a.ID, a)
	if err := s.republish(actor, "verified agent "+a.ID); err != nil {
		fail(w, 500, "saved but snapshot rebuild failed: %v", err)
		return
	}
	writeJSON(w, 200, a)
}

// ---- incidents & actions ----

func (s *Server) listIncidents(w http.ResponseWriter, r *http.Request, _ string) {
	items, err := s.st.Incidents(r.URL.Query().Get("status"), 200)
	if err != nil {
		fail(w, 500, "%v", err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) getIncident(w http.ResponseWriter, r *http.Request, _ string) {
	id, _ := pathID(r)
	inc, err := s.st.Incident(id)
	if err != nil {
		fail(w, 404, "not found")
		return
	}
	ev, _ := s.st.Evidence(id)
	acts, _ := s.st.Actions(id, 50)
	writeJSON(w, 200, map[string]any{"incident": inc, "evidence": ev, "actions": acts})
}

func (s *Server) incidentStatus(w http.ResponseWriter, r *http.Request, actor string) {
	id, _ := pathID(r)
	var in struct {
		Status string `json:"status"`
		Owner  string `json:"owner"`
	}
	readJSON(r, &in)
	switch in.Status {
	case "open", "investigating", "contained", "closed", "false_positive":
	default:
		fail(w, 400, "invalid status")
		return
	}
	if err := s.st.SetIncidentStatus(id, in.Status, in.Owner); err != nil {
		fail(w, 500, "%v", err)
		return
	}
	s.st.Audit(actor, "incident.status", fmt.Sprint(id), in)
	writeJSON(w, 200, map[string]any{"id": id, "status": in.Status})
}

var actionDecision = map[string]contract.Decision{
	"block": contract.Deny, "tarpit": contract.Tarpit, "deceive": contract.Deceive, "rate_limit": contract.RateLimit, "challenge": contract.Challenge,
}

func tierFor(target string, ttl int) string {
	if strings.HasPrefix(target, "subnet:") || strings.HasPrefix(target, "asn:") || ttl > 24*3600 {
		return "T2"
	}
	return "T1"
}

func (s *Server) proposeAction(w http.ResponseWriter, r *http.Request, actor string) {
	id, _ := pathID(r)
	if _, err := s.st.Incident(id); err != nil {
		fail(w, 404, "incident not found")
		return
	}
	var in store.Action
	if err := readJSON(r, &in); err != nil {
		fail(w, 400, "bad json")
		return
	}
	if _, ok := actionDecision[in.ActionType]; !ok {
		fail(w, 400, "action_type must be one of block|tarpit|deceive|rate_limit|challenge (allowlisted actions only)")
		return
	}
	if in.Target == "" || !strings.Contains(in.Target, ":") || in.TTL <= 0 {
		fail(w, 400, "target entity key (ip:/fp:/session:/subject:/subnet:) and ttl required")
		return
	}
	if in.TTL > 7*24*3600 {
		fail(w, 400, "ttl beyond 7 days is a T3 change and not allowed")
		return
	}
	in.IncidentID, in.ProposedBy, in.Tier = id, actor, tierFor(in.Target, in.TTL)
	in.IdempotencyKey = r.Header.Get("Idempotency-Key")
	a, err := s.st.CreateAction(in)
	if err != nil {
		fail(w, 500, "%v", err)
		return
	}
	s.st.Audit(actor, "action.propose", fmt.Sprint(a.ID), a)
	writeJSON(w, 201, a)
}

func requiredApprovals(tier string) int {
	if tier == "T2" {
		return 2
	}
	return 1
}

func (s *Server) loadAction(w http.ResponseWriter, r *http.Request) (store.Action, bool) {
	id, _ := pathID(r)
	a, err := s.st.ActionByID(id)
	if err != nil {
		fail(w, 404, "action not found")
		return a, false
	}
	return a, true
}

func (s *Server) approveAction(w http.ResponseWriter, r *http.Request, actor string) {
	a, ok := s.loadAction(w, r)
	if !ok {
		return
	}
	if a.Status != "proposed" && a.Status != "approved" {
		fail(w, 409, "action is %s", a.Status)
		return
	}
	if a.ProposedBy == actor && !s.single {
		fail(w, 403, "proposer cannot approve their own action")
		return
	}
	for _, x := range a.Approvals {
		if x == actor {
			fail(w, 409, "already approved by %s", actor)
			return
		}
	}
	a.Approvals = append(a.Approvals, actor)
	if len(a.Approvals) >= requiredApprovals(a.Tier) {
		a.Status = "approved"
	}
	s.st.UpdateAction(a)
	s.st.Audit(actor, "action.approve", fmt.Sprint(a.ID), map[string]any{"approvals": a.Approvals, "tier": a.Tier})
	writeJSON(w, 200, a)
}

func (s *Server) executeAction(w http.ResponseWriter, r *http.Request, actor string) {
	a, ok := s.loadAction(w, r)
	if !ok {
		return
	}
	if a.Status == "executed" {
		writeJSON(w, 200, a) // idempotent
		return
	}
	if a.Status != "approved" {
		fail(w, 409, "action needs %d approval(s); status=%s", requiredApprovals(a.Tier), a.Status)
		return
	}
	entry := contract.FeedEntry{Kind: "decision", EntityKey: a.Target, Action: actionDecision[a.ActionType], TTLSeconds: a.TTL,
		ReasonCode: fmt.Sprintf("INCIDENT-%d/ACTION-%d", a.IncidentID, a.ID), Source: "incident-response", Tier: a.Tier}
	if entry.Action == contract.Tarpit {
		entry.Tarpit = &contract.TarpitSpec{DelayMS: 3000}
	}
	if entry.Action == contract.Deceive {
		entry.Deception = &contract.DeceptionSpec{BundleID: "labyrinth-v1"}
	}
	out, err := s.issuer.Issue(entry)
	if err != nil {
		fail(w, 422, "%v", err)
		return
	}
	a.Status, a.FeedEntryID = "executed", out[0].ID
	s.st.UpdateAction(a)
	s.st.Audit(actor, "action.execute", fmt.Sprint(a.ID), out[0])
	writeJSON(w, 200, a)
}

func (s *Server) rollbackAction(w http.ResponseWriter, r *http.Request, actor string) {
	a, ok := s.loadAction(w, r)
	if !ok {
		return
	}
	if a.Status != "executed" || a.FeedEntryID == "" {
		fail(w, 409, "only executed actions can be rolled back")
		return
	}
	if _, err := s.issuer.Issue(contract.FeedEntry{Kind: "revoke", EntityKey: a.Target, RevokesID: a.FeedEntryID, TTLSeconds: a.TTL + 60,
		ReasonCode: fmt.Sprintf("ROLLBACK-ACTION-%d", a.ID), Source: "admin", Tier: "T2"}); err != nil {
		fail(w, 422, "%v", err)
		return
	}
	a.Status = "rolled_back"
	s.st.UpdateAction(a)
	s.st.Audit(actor, "action.rollback", fmt.Sprint(a.ID), nil)
	writeJSON(w, 200, a)
}

func (s *Server) listActions(w http.ResponseWriter, r *http.Request, _ string) {
	a, _ := s.st.Actions(0, 200)
	writeJSON(w, 200, map[string]any{"items": a})
}

// ---- analytics ----

func (s *Server) queryEvents(w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	eq := store.EventQuery{IP: q.Get("ip_pseudo"), FP: q.Get("fp_combo"), Session: q.Get("session_hash"), Decision: q.Get("decision"),
		LabLabel: q.Get("lab_label"), PathClass: q.Get("path_class"), Limit: atoi(q.Get("limit"))}
	if v := q.Get("minutes"); v != "" {
		eq.Since = time.Now().Add(-time.Duration(atoi(v)) * time.Minute)
	}
	evs, err := s.st.Events(eq)
	if err != nil {
		fail(w, 500, "%v", err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": evs})
}

func (s *Server) funnel(w http.ResponseWriter, r *http.Request, _ string) {
	mins := 60
	if v := r.URL.Query().Get("minutes"); v != "" {
		mins = atoi(v)
	}
	f, err := s.st.Funnel(time.Now().Add(-time.Duration(mins) * time.Minute))
	if err != nil {
		fail(w, 500, "%v", err)
		return
	}
	writeJSON(w, 200, f)
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request, _ string) {
	a, err := s.st.AuditList(200)
	if err != nil {
		fail(w, 500, "%v", err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": a})
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	active := s.issuer.Active()
	fmt.Fprintf(w, "aegismesh_events_ingested_total %d\n", s.ingested)
	fmt.Fprintf(w, "aegismesh_events_dropped_total %d\n", s.dropped)
	fmt.Fprintf(w, "aegismesh_detector_processed_total %d\n", s.det.Processed)
	fmt.Fprintf(w, "aegismesh_feed_seq %d\n", s.issuer.Seq())
	fmt.Fprintf(w, "aegismesh_feed_active_entries %d\n", len(active))
	tripped := 0
	if s.issuer.Tripped() {
		tripped = 1
	}
	fmt.Fprintf(w, "aegismesh_feed_tripped %d\n", tripped)
}

var errNotFound = errors.New("not found")
