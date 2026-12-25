// Command control-plane is the AegisMesh control plane for the Lite profile:
// gateway API, policy manager/compiler/distributor, decision feed, event
// ingestion, behavior detector, incidents/actions and backtest in one
// process. Each part is a separate package/handler so it can be split into
// the Deployments of §11.1 without changing contracts.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/engine"
	"aegismesh.local/aegismesh/pkg/feed"
	"aegismesh.local/aegismesh/pkg/policy"
	"aegismesh.local/aegismesh/pkg/pseudo"
	"aegismesh.local/aegismesh/pkg/signals"
	"aegismesh.local/aegismesh/pkg/store"
)

type Server struct {
	log     *slog.Logger
	st      *store.Store
	signer  *policy.Signer
	issuer  *feed.Issuer
	det     *signals.Detector
	central *engine.Engine    // centralized decision path (POST /api/v1/decisions)
	admins  map[string]string // token -> actor
	gwToken string
	single  bool // allow single-admin approvals (dev/lab only)

	mu                sync.RWMutex
	snapJSON          []byte
	snapVer           string
	events            chan contract.AccessEvent
	ingested, dropped int64
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	listen := flag.String("listen", env("AEGIS_LISTEN", ":8480"), "listen address")
	dataDir := flag.String("data", env("AEGIS_DATA_DIR", "./data"), "data directory")
	bootstrap := flag.String("bootstrap", env("AEGIS_BOOTSTRAP_POLICY", ""), "policy bundle YAML published if none exists")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Error("data dir", "err", err)
		os.Exit(1)
	}
	st, err := store.Open(filepath.Join(*dataDir, "aegismesh.db"))
	if err != nil {
		log.Error("store", "err", err)
		os.Exit(1)
	}
	signer, err := policy.LoadOrCreateSigner(env("AEGIS_SIGNING_KEY_FILE", filepath.Join(*dataDir, "policy-signing.key")))
	if err != nil {
		log.Error("signer", "err", err)
		os.Exit(1)
	}
	s := &Server{
		log: log, st: st, signer: signer, det: signals.New(),
		admins: parseAdmins(env("AEGIS_ADMIN_TOKENS", "")), gwToken: env("AEGIS_GATEWAY_TOKEN", ""),
		single: env("AEGIS_SINGLE_ADMIN", "") == "1",
		events: make(chan contract.AccessEvent, 50_000),
	}
	if len(s.admins) == 0 {
		tok := randToken()
		s.admins[tok] = "admin"
		log.Warn("AEGIS_ADMIN_TOKENS not set; generated a one-off admin token", "token", tok)
	}
	// Public key published for gateways (also at GET /api/v1/keys).
	os.WriteFile(filepath.Join(*dataDir, "policy-signing.pub"), []byte(signer.PublicB64()+"\n"), 0o644)

	live, maxSeq, _ := st.LiveFeedEntries()
	s.issuer = feed.NewIssuer(signer, maxSeq, atoi(env("AEGIS_FEED_QUOTA_PER_MIN", "600")), st.PutFeedEntry)
	s.issuer.Restore(live)
	s.issuer.OnTrip = func(reason string) {
		log.Error("DECISION FEED HALTED", "reason", reason)
		st.Audit("system", "feed.halt", "decision-feed", map[string]string{"reason": reason})
	}
	s.det.OnIncident = s.onIncident

	s.central = engine.New(engine.Options{GatewayID: "control-plane-central"})
	v, _ := policy.NewVerifier(signer.PublicB64())
	s.central.Feed.SetVerifier(v)

	if err := s.loadCurrentSnapshot(); err != nil {
		log.Info("no published snapshot yet", "err", err)
		if *bootstrap != "" {
			if err := s.bootstrapPolicy(*bootstrap); err != nil {
				log.Error("bootstrap policy", "err", err)
				os.Exit(1)
			}
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go s.detectorLoop(ctx)
	go s.maintenance(ctx, time.Duration(atoi(env("AEGIS_RETENTION_DAYS", "30")))*24*time.Hour)
	go s.centralFeed(ctx)

	srv := &http.Server{Addr: *listen, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sh, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		srv.Shutdown(sh)
	}()
	log.Info("aegismesh control-plane listening", "addr", *listen, "public_key", signer.PublicB64(), "key_id", signer.KeyID)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Error("listen", "err", err)
		os.Exit(1)
	}
}

func parseAdmins(s string) map[string]string {
	m := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		actor, tok, ok := strings.Cut(part, ":")
		if !ok {
			continue
		}
		m[tok] = actor
	}
	return m
}

func randToken() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func atoi(s string) int {
	var n int
	fmt.Sscan(s, &n)
	return n
}

// ---- snapshot management ----

func (s *Server) loadCurrentSnapshot() error {
	p, err := s.st.PublishedPolicy()
	if err != nil {
		return err
	}
	snap, ok := s.st.GetKV("snapshot_current")
	if !ok || snap == "" {
		snap = p.Snapshot
	}
	return s.installSnapshot([]byte(snap))
}

func (s *Server) installSnapshot(b []byte) error {
	var snap policy.Snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return err
	}
	s.mu.Lock()
	s.snapJSON, s.snapVer = b, snap.Body.Version
	s.mu.Unlock()
	s.det.SetWeights(snap.Body.Policy.SignalWeights)
	return s.central.Load(&snap)
}

// pseudoKeys returns the current/previous pseudonymization keys, rotating weekly.
func (s *Server) pseudoKeys() (pseudo.Key, *pseudo.Key, string) {
	var cur pseudo.Key
	var prev *pseudo.Key
	if v, ok := s.st.GetKV("pseudo_current"); ok {
		json.Unmarshal([]byte(v), &cur)
	}
	if v, ok := s.st.GetKV("pseudo_prev"); ok {
		var p pseudo.Key
		if json.Unmarshal([]byte(v), &p) == nil {
			prev = &p
		}
	}
	rotatedAt, _ := s.st.GetKV("pseudo_rotated_at")
	t, _ := time.Parse(time.RFC3339, rotatedAt)
	if cur.Secret == "" || time.Since(t) > 7*24*time.Hour {
		if cur.Secret != "" {
			c := cur
			prev = &c
			b, _ := json.Marshal(c)
			s.st.SetKV("pseudo_prev", string(b))
		}
		sec := make([]byte, 32)
		rand.Read(sec)
		cur = pseudo.Key{ID: time.Now().UTC().Format("20060102"), Secret: base64.StdEncoding.EncodeToString(sec)}
		b, _ := json.Marshal(cur)
		s.st.SetKV("pseudo_current", string(b))
		s.st.SetKV("pseudo_rotated_at", time.Now().UTC().Format(time.RFC3339))
	}
	canary, ok := s.st.GetKV("canary_secret")
	if !ok {
		canary = randToken()
		s.st.SetKV("canary_secret", canary)
	}
	return cur, prev, canary
}

func (s *Server) agents() []policy.VerifiedAgent {
	docs, _ := s.st.Agents()
	out := []policy.VerifiedAgent{}
	for _, d := range docs {
		var a policy.VerifiedAgent
		if json.Unmarshal(d, &a) == nil {
			out = append(out, a)
		}
	}
	return out
}

// buildAndSign compiles a policy row into a signed snapshot.
func (s *Server) buildAndSign(row store.PolicyRow) (policy.Snapshot, []byte, error) {
	bd, err := policy.ParseYAML([]byte(row.Document))
	if err != nil {
		return policy.Snapshot{}, nil, err
	}
	if len(bd.Policies) != 1 {
		return policy.Snapshot{}, nil, fmt.Errorf("bundle must contain exactly one SecurityPolicy")
	}
	var apps []policy.AppSpec
	for _, a := range bd.Apps {
		apps = append(apps, a.Spec)
	}
	if errs := policy.Validate(bd.Policies[0], apps, time.Now()); len(errs) > 0 {
		return policy.Snapshot{}, nil, fmt.Errorf("validation: %s", strings.Join(errs, "; "))
	}
	cur, prev, canary := s.pseudoKeys()
	rev := atoi(func() string { v, _ := s.st.GetKV("snapshot_rev"); return v }()) + 1
	s.st.SetKV("snapshot_rev", fmt.Sprint(rev))
	body := policy.Build(policy.BuildInput{
		Version: fmt.Sprintf("%s.r%d", row.Version, rev), Policy: bd.Policies[0], Apps: apps,
		Agents: append(s.agents(), bd.Agents...), PseudoKey: cur, PseudoPrev: prev, CanarySecret: canary,
	})
	snap, err := policy.SignSnapshot(s.signer, body)
	if err != nil {
		return snap, nil, err
	}
	b, _ := json.Marshal(snap)
	return snap, b, nil
}

func (s *Server) publish(row store.PolicyRow, actor string) (policy.Snapshot, error) {
	snap, b, err := s.buildAndSign(row)
	if err != nil {
		return snap, err
	}
	if err := s.st.Publish(row.ID, actor, string(b), snap.KeyID, snap.Signature); err != nil {
		return snap, err
	}
	s.st.SetKV("snapshot_current", string(b))
	if err := s.installSnapshot(b); err != nil {
		return snap, err
	}
	s.st.Audit(actor, "policy.publish", fmt.Sprint(row.ID), map[string]string{"version": snap.Body.Version, "key_id": snap.KeyID})
	s.log.Info("policy published", "policy", row.Name, "snapshot", snap.Body.Version, "by", actor)
	return snap, nil
}

// republish rebuilds the current snapshot (agent registry change, key rotation).
func (s *Server) republish(actor, reason string) error {
	row, err := s.st.PublishedPolicy()
	if err != nil {
		return err
	}
	snap, b, err := s.buildAndSign(row)
	if err != nil {
		return err
	}
	s.st.SetKV("snapshot_current", string(b))
	s.st.Audit(actor, "snapshot.rebuild", snap.Body.Version, map[string]string{"reason": reason})
	return s.installSnapshot(b)
}

func (s *Server) bootstrapPolicy(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	bd, err := policy.ParseYAML(b)
	if err != nil {
		return err
	}
	if len(bd.Policies) != 1 {
		return fmt.Errorf("bootstrap bundle must contain one SecurityPolicy")
	}
	for _, a := range bd.Agents {
		if strings.HasPrefix(a.KeyHash, "REPLACE") {
			continue
		}
		ab, _ := json.Marshal(a)
		s.st.PutAgent(a.ID, ab)
	}
	ver := bd.Policies[0].Metadata.Name + "-v1"
	id, err := s.st.CreatePolicy(bd.Policies[0].Metadata.Name, ver, string(b), "bootstrap")
	if err != nil {
		return err
	}
	row, _ := s.st.GetPolicy(id)
	_, err = s.publish(row, "bootstrap")
	return err
}

// ---- background loops ----

func (s *Server) detectorLoop(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	gc := time.NewTicker(time.Minute)
	defer tick.Stop()
	defer gc.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-s.events:
			s.det.Process(e)
		case <-tick.C:
			if ups := s.det.RiskUpdates(20); len(ups) > 0 {
				if _, err := s.issuer.Issue(ups...); err != nil {
					s.log.Warn("risk publish", "err", err)
				}
			}
		case <-gc.C:
			s.det.GC()
		}
	}
}

func (s *Server) maintenance(ctx context.Context, retention time.Duration) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := s.st.PurgeEvents(retention); err == nil && n > 0 {
				s.log.Info("retention purge", "events", n)
			}
			// Weekly pseudonym key rotation triggers a rebuild.
			if v, _ := s.st.GetKV("pseudo_rotated_at"); v != "" {
				if t, _ := time.Parse(time.RFC3339, v); time.Since(t) > 7*24*time.Hour {
					s.republish("system", "pseudonym key rotation")
				}
			}
		}
	}
}

// centralFeed keeps the centralized engine's feed current.
func (s *Server) centralFeed(ctx context.Context) {
	s.central.Feed.Apply(s.issuer.Since(0))
	ch, cancel := s.issuer.Subscribe()
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-ch:
			s.central.Feed.Apply(b)
		}
	}
}

func (s *Server) onIncident(h signals.IncidentHint) {
	id, created, err := s.st.UpsertIncident(store.Incident{
		Title: h.Title, Severity: h.Severity, CampaignKey: h.CampaignKey, AdversaryClass: h.AdversaryClass,
		Entities: h.Entities, Signals: h.Signals, Confidence: h.Confidence, EventCount: 1,
	})
	if err != nil {
		s.log.Warn("incident upsert", "err", err)
		return
	}
	if created {
		s.log.Info("incident opened", "id", id, "title", h.Title, "severity", h.Severity, "class", h.AdversaryClass)
		s.st.Audit("behavior-detector", "incident.open", fmt.Sprint(id), h)
	}
	if h.EventID != "" && (created || h.Severity == "high" || h.Severity == "critical") {
		s.st.AddEvidence(id, "access_event", "event:"+h.EventID, "")
	}
}
