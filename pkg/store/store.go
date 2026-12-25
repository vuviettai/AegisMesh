// Package store is the control-plane persistence layer. The Lite profile
// uses SQLite (pure Go); the schema maps 1:1 to the PostgreSQL model of §12
// and the event table to the ClickHouse access_events table (see
// contracts/sql). Redis/ClickHouse are never the source of configuration.
package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"aegismesh.local/aegismesh/pkg/contract"
)

type Store struct {
	DB *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS security_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  version TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL,            -- draft | validated | published | superseded | rolled_back
  document TEXT NOT NULL,          -- YAML bundle (policy + apps + agents)
  created_by TEXT, approved_by TEXT,
  created_at TEXT NOT NULL, published_at TEXT,
  backtest_run_id INTEGER, signature TEXT, key_id TEXT, snapshot TEXT
);
CREATE TABLE IF NOT EXISTS verified_agents (
  id TEXT PRIMARY KEY, doc TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS gateways (
  id TEXT PRIMARY KEY, adapter_type TEXT, version TEXT, status TEXT,
  last_seen_at TEXT, policy_version TEXT, feed_version TEXT, stats TEXT
);
CREATE TABLE IF NOT EXISTS entity_decisions (
  id TEXT PRIMARY KEY, seq INTEGER NOT NULL, kind TEXT NOT NULL, entity_key TEXT NOT NULL,
  action TEXT, score INTEGER, ttl INTEGER, reason_code TEXT, source TEXT, tier TEXT,
  issued_at TEXT, expires_at TEXT, revoked_at TEXT, doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ed_entity ON entity_decisions(entity_key);
CREATE INDEX IF NOT EXISTS ix_ed_exp ON entity_decisions(expires_at);
CREATE TABLE IF NOT EXISTS access_events (
  event_id TEXT PRIMARY KEY, ts TEXT NOT NULL, gateway_id TEXT, app_id TEXT, route_id TEXT,
  route_matched INTEGER, path_class TEXT, status INTEGER, decision TEXT, intended TEXT,
  ip_pseudo TEXT, fp_combo TEXT, session_hash TEXT, risk INTEGER, lab_label TEXT, doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ev_ts ON access_events(ts);
CREATE INDEX IF NOT EXISTS ix_ev_ip ON access_events(ip_pseudo);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, severity TEXT NOT NULL, status TEXT NOT NULL,
  first_seen TEXT, last_seen TEXT, confidence REAL, owner TEXT, campaign_key TEXT UNIQUE,
  adversary_class TEXT, entities TEXT, signals TEXT, event_count INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS incident_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER, evidence_type TEXT, object_ref TEXT,
  redaction_status TEXT, hash TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS security_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER, action_type TEXT NOT NULL, target TEXT NOT NULL,
  ttl INTEGER, tier TEXT, status TEXT NOT NULL, proposed_by TEXT, approvals TEXT, reason TEXT,
  idempotency_key TEXT UNIQUE, feed_entry_id TEXT, rollback_ref TEXT, created_at TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS backtest_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, policy_ref TEXT, dataset_window TEXT, hits INTEGER,
  est_false_positives INTEGER, result TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
`

func Open(path string) (*Store, error) {
	dsn := path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: single writer
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	return &Store{DB: db}, nil
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTS(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// ---- kv ----

func (s *Store) GetKV(k string) (string, bool) {
	var v string
	err := s.DB.QueryRow(`SELECT v FROM kv WHERE k=?`, k).Scan(&v)
	return v, err == nil
}

func (s *Store) SetKV(k, v string) error {
	_, err := s.DB.Exec(`INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

// ---- audit ----

func (s *Store) Audit(actor, action, target string, detail any) {
	b, _ := json.Marshal(detail)
	s.DB.Exec(`INSERT INTO audit_log(ts,actor,action,target,detail) VALUES(?,?,?,?,?)`, ts(time.Now()), actor, action, target, string(b))
}

type AuditEntry struct {
	ID     int64           `json:"id"`
	TS     string          `json:"ts"`
	Actor  string          `json:"actor"`
	Action string          `json:"action"`
	Target string          `json:"target"`
	Detail json.RawMessage `json:"detail"`
}

func (s *Store) AuditList(limit int) ([]AuditEntry, error) {
	rows, err := s.DB.Query(`SELECT id,ts,actor,action,target,detail FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var a AuditEntry
		var d string
		rows.Scan(&a.ID, &a.TS, &a.Actor, &a.Action, &a.Target, &d)
		a.Detail = json.RawMessage(d)
		out = append(out, a)
	}
	return out, nil
}

// ---- policies ----

type PolicyRow struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Version       string `json:"version"`
	Status        string `json:"status"`
	Document      string `json:"document,omitempty"`
	CreatedBy     string `json:"created_by"`
	ApprovedBy    string `json:"approved_by,omitempty"`
	CreatedAt     string `json:"created_at"`
	PublishedAt   string `json:"published_at,omitempty"`
	BacktestRunID *int64 `json:"backtest_run_id,omitempty"`
	KeyID         string `json:"key_id,omitempty"`
	Snapshot      string `json:"-"`
}

func (s *Store) CreatePolicy(name, version, doc, by string) (int64, error) {
	r, err := s.DB.Exec(`INSERT INTO security_policies(name,version,status,document,created_by,created_at) VALUES(?,?,?,?,?,?)`,
		name, version, "draft", doc, by, ts(time.Now()))
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

const policyCols = `id,name,version,status,document,COALESCE(created_by,''),COALESCE(approved_by,''),created_at,COALESCE(published_at,''),backtest_run_id,COALESCE(key_id,''),COALESCE(snapshot,'')`

func scanPolicy(sc interface{ Scan(...any) error }) (PolicyRow, error) {
	var p PolicyRow
	var bt sql.NullInt64
	err := sc.Scan(&p.ID, &p.Name, &p.Version, &p.Status, &p.Document, &p.CreatedBy, &p.ApprovedBy, &p.CreatedAt, &p.PublishedAt, &bt, &p.KeyID, &p.Snapshot)
	if bt.Valid {
		p.BacktestRunID = &bt.Int64
	}
	return p, err
}

func (s *Store) GetPolicy(id int64) (PolicyRow, error) {
	return scanPolicy(s.DB.QueryRow(`SELECT `+policyCols+` FROM security_policies WHERE id=?`, id))
}

func (s *Store) ListPolicies() ([]PolicyRow, error) {
	rows, err := s.DB.Query(`SELECT ` + policyCols + ` FROM security_policies ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PolicyRow
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		p.Document, p.Snapshot = "", ""
		out = append(out, p)
	}
	return out, nil
}

func (s *Store) PublishedPolicy() (PolicyRow, error) {
	return scanPolicy(s.DB.QueryRow(`SELECT ` + policyCols + ` FROM security_policies WHERE status='published' ORDER BY published_at DESC LIMIT 1`))
}

func (s *Store) SetPolicyStatus(id int64, status string) error {
	_, err := s.DB.Exec(`UPDATE security_policies SET status=? WHERE id=?`, status, id)
	return err
}

func (s *Store) SetBacktest(id, run int64) error {
	_, err := s.DB.Exec(`UPDATE security_policies SET backtest_run_id=? WHERE id=?`, run, id)
	return err
}

// Publish marks id published with its signed snapshot; supersedes the previous one.
func (s *Store) Publish(id int64, approvedBy, snapshotJSON, keyID, sig string) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE security_policies SET status='superseded' WHERE status='published'`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE security_policies SET status='published', approved_by=?, published_at=?, snapshot=?, key_id=?, signature=? WHERE id=?`,
		approvedBy, ts(time.Now()), snapshotJSON, keyID, sig, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ---- verified agents ----

func (s *Store) PutAgent(id string, doc []byte) error {
	_, err := s.DB.Exec(`INSERT INTO verified_agents(id,doc,updated_at) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET doc=excluded.doc, updated_at=excluded.updated_at`, id, string(doc), ts(time.Now()))
	return err
}

func (s *Store) Agents() ([][]byte, error) {
	rows, err := s.DB.Query(`SELECT doc FROM verified_agents ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var d string
		rows.Scan(&d)
		out = append(out, []byte(d))
	}
	return out, nil
}

// ---- gateways ----

type Gateway struct {
	ID            string          `json:"id"`
	AdapterType   string          `json:"adapter_type"`
	Version       string          `json:"version"`
	Status        string          `json:"status"`
	LastSeenAt    string          `json:"last_seen_at"`
	PolicyVersion string          `json:"policy_version"`
	FeedVersion   string          `json:"feed_version"`
	Stats         json.RawMessage `json:"stats"`
}

func (s *Store) Heartbeat(g Gateway) error {
	_, err := s.DB.Exec(`INSERT INTO gateways(id,adapter_type,version,status,last_seen_at,policy_version,feed_version,stats) VALUES(?,?,?,?,?,?,?,?)
	ON CONFLICT(id) DO UPDATE SET adapter_type=excluded.adapter_type, version=excluded.version, status=excluded.status, last_seen_at=excluded.last_seen_at,
	policy_version=excluded.policy_version, feed_version=excluded.feed_version, stats=excluded.stats`,
		g.ID, g.AdapterType, g.Version, "up", ts(time.Now()), g.PolicyVersion, g.FeedVersion, string(g.Stats))
	return err
}

func (s *Store) Gateways() ([]Gateway, error) {
	rows, err := s.DB.Query(`SELECT id,COALESCE(adapter_type,''),COALESCE(version,''),COALESCE(status,''),COALESCE(last_seen_at,''),COALESCE(policy_version,''),COALESCE(feed_version,''),COALESCE(stats,'{}') FROM gateways ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Gateway
	for rows.Next() {
		var g Gateway
		var st string
		rows.Scan(&g.ID, &g.AdapterType, &g.Version, &g.Status, &g.LastSeenAt, &g.PolicyVersion, &g.FeedVersion, &st)
		g.Stats = json.RawMessage(st)
		if time.Since(parseTS(g.LastSeenAt)) > time.Minute {
			g.Status = "stale"
		}
		out = append(out, g)
	}
	return out, nil
}

// ---- feed entries ----

func (s *Store) PutFeedEntry(e contract.FeedEntry) error {
	b, _ := json.Marshal(e)
	_, err := s.DB.Exec(`INSERT INTO entity_decisions(id,seq,kind,entity_key,action,score,ttl,reason_code,source,tier,issued_at,expires_at,doc) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.Seq, e.Kind, e.EntityKey, string(e.Action), e.Score, e.TTLSeconds, e.ReasonCode, e.Source, e.Tier, ts(e.IssuedAt), ts(e.ExpiresAt), string(b))
	if err == nil && e.Kind == "revoke" {
		s.DB.Exec(`UPDATE entity_decisions SET revoked_at=? WHERE id=?`, ts(time.Now()), e.RevokesID)
	}
	return err
}

func (s *Store) LiveFeedEntries() ([]contract.FeedEntry, int64, error) {
	var maxSeq sql.NullInt64
	s.DB.QueryRow(`SELECT MAX(seq) FROM entity_decisions`).Scan(&maxSeq)
	rows, err := s.DB.Query(`SELECT doc FROM entity_decisions WHERE expires_at > ? ORDER BY seq`, ts(time.Now()))
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []contract.FeedEntry
	for rows.Next() {
		var d string
		rows.Scan(&d)
		var e contract.FeedEntry
		if json.Unmarshal([]byte(d), &e) == nil {
			out = append(out, e)
		}
	}
	return out, maxSeq.Int64, nil
}

type DecisionRow struct {
	contract.FeedEntry
	RevokedAt string `json:"revoked_at,omitempty"`
}

func (s *Store) Decisions(entity string, liveOnly bool, limit int) ([]DecisionRow, error) {
	q := `SELECT doc, COALESCE(revoked_at,'') FROM entity_decisions WHERE kind='decision'`
	var args []any
	if entity != "" {
		q += ` AND entity_key=?`
		args = append(args, entity)
	}
	if liveOnly {
		q += ` AND expires_at > ? AND revoked_at IS NULL`
		args = append(args, ts(time.Now()))
	}
	q += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DecisionRow
	for rows.Next() {
		var d, rv string
		rows.Scan(&d, &rv)
		var r DecisionRow
		json.Unmarshal([]byte(d), &r.FeedEntry)
		r.RevokedAt = rv
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) FeedEntry(id string) (contract.FeedEntry, error) {
	var d string
	err := s.DB.QueryRow(`SELECT doc FROM entity_decisions WHERE id=?`, id).Scan(&d)
	var e contract.FeedEntry
	if err == nil {
		err = json.Unmarshal([]byte(d), &e)
	}
	return e, err
}

// ---- events ----

func (s *Store) InsertEvents(evs []contract.AccessEvent) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	st, err := tx.Prepare(`INSERT OR IGNORE INTO access_events(event_id,ts,gateway_id,app_id,route_id,route_matched,path_class,status,decision,intended,ip_pseudo,fp_combo,session_hash,risk,lab_label,doc) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	for _, e := range evs {
		b, _ := json.Marshal(e)
		m := 0
		if e.RouteMatched {
			m = 1
		}
		if _, err := st.Exec(e.EventID, ts(e.Timestamp), e.GatewayID, e.AppID, e.RouteID, m, e.PathClass, e.Status, string(e.Decision), string(e.IntendedDecision),
			e.Client.IPPseudo, e.Client.FPCombo, e.Identity.SessionHash, e.RiskScore, e.LabLabel, string(b)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

type EventQuery struct {
	Since, Until                                   time.Time
	IP, FP, Session, Decision, LabLabel, PathClass string
	Limit                                          int
}

func (s *Store) Events(q EventQuery) ([]contract.AccessEvent, error) {
	var where []string
	var args []any
	if !q.Since.IsZero() {
		where = append(where, "ts >= ?")
		args = append(args, ts(q.Since))
	}
	if !q.Until.IsZero() {
		where = append(where, "ts < ?")
		args = append(args, ts(q.Until))
	}
	for col, v := range map[string]string{"ip_pseudo": q.IP, "fp_combo": q.FP, "session_hash": q.Session, "decision": q.Decision, "lab_label": q.LabLabel, "path_class": q.PathClass} {
		if v != "" {
			where = append(where, col+" = ?")
			args = append(args, v)
		}
	}
	sqlq := `SELECT doc FROM access_events`
	if len(where) > 0 {
		sqlq += " WHERE " + strings.Join(where, " AND ")
	}
	if q.Limit <= 0 {
		q.Limit = 500
	}
	sqlq += " ORDER BY ts DESC LIMIT ?"
	args = append(args, q.Limit)
	rows, err := s.DB.Query(sqlq, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []contract.AccessEvent
	for rows.Next() {
		var d string
		rows.Scan(&d)
		var e contract.AccessEvent
		if json.Unmarshal([]byte(d), &e) == nil {
			out = append(out, e)
		}
	}
	return out, nil
}

// PurgeEvents applies retention (§15: raw events 30–90 days).
func (s *Store) PurgeEvents(olderThan time.Duration) (int64, error) {
	r, err := s.DB.Exec(`DELETE FROM access_events WHERE ts < ?`, ts(time.Now().Add(-olderThan)))
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// Funnel returns counts by decision and path_class since t (dashboard).
func (s *Store) Funnel(since time.Time) (map[string]map[string]int, error) {
	rows, err := s.DB.Query(`SELECT decision, COALESCE(intended,''), path_class, COUNT(*) FROM access_events WHERE ts >= ? GROUP BY 1,2,3`, ts(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int{"decision": {}, "intended": {}, "path_class": {}}
	for rows.Next() {
		var d, i, pc string
		var n int
		rows.Scan(&d, &i, &pc, &n)
		out["decision"][d] += n
		if i != "" {
			out["intended"][i] += n
		}
		out["path_class"][pc] += n
	}
	return out, nil
}
