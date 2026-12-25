package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"time"
)

type Incident struct {
	ID             int64    `json:"id"`
	Title          string   `json:"title"`
	Severity       string   `json:"severity"`
	Status         string   `json:"status"`
	FirstSeen      string   `json:"first_seen"`
	LastSeen       string   `json:"last_seen"`
	Confidence     float64  `json:"confidence"`
	Owner          string   `json:"owner,omitempty"`
	CampaignKey    string   `json:"campaign_key"`
	AdversaryClass string   `json:"adversary_class,omitempty"`
	Entities       []string `json:"entities"`
	Signals        []string `json:"signals"`
	EventCount     int      `json:"event_count"`
}

var sevRank = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}

// UpsertIncident groups by campaign key (fp_combo/subnet/canary), merging
// entities and signals and escalating severity monotonically.
func (s *Store) UpsertIncident(in Incident) (int64, bool, error) {
	now := ts(time.Now())
	var cur Incident
	var ents, sigs string
	err := s.DB.QueryRow(`SELECT id,severity,status,entities,signals,event_count,confidence FROM incidents WHERE campaign_key=?`, in.CampaignKey).
		Scan(&cur.ID, &cur.Severity, &cur.Status, &ents, &sigs, &cur.EventCount, &cur.Confidence)
	if errors.Is(err, sql.ErrNoRows) {
		e, _ := json.Marshal(uniq(in.Entities))
		g, _ := json.Marshal(uniq(in.Signals))
		r, err := s.DB.Exec(`INSERT INTO incidents(title,severity,status,first_seen,last_seen,confidence,campaign_key,adversary_class,entities,signals,event_count) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			in.Title, in.Severity, "open", now, now, in.Confidence, in.CampaignKey, in.AdversaryClass, string(e), string(g), in.EventCount)
		if err != nil {
			return 0, false, err
		}
		id, _ := r.LastInsertId()
		return id, true, nil
	} else if err != nil {
		return 0, false, err
	}
	json.Unmarshal([]byte(ents), &cur.Entities)
	json.Unmarshal([]byte(sigs), &cur.Signals)
	sev := cur.Severity
	if sevRank[in.Severity] > sevRank[sev] {
		sev = in.Severity
	}
	conf := cur.Confidence
	if in.Confidence > conf {
		conf = in.Confidence
	}
	status := cur.Status
	if status == "closed" {
		status = "reopened"
	}
	e, _ := json.Marshal(capList(uniq(append(cur.Entities, in.Entities...)), 200))
	g, _ := json.Marshal(uniq(append(cur.Signals, in.Signals...)))
	_, err = s.DB.Exec(`UPDATE incidents SET severity=?, status=?, last_seen=?, confidence=?, entities=?, signals=?, event_count=event_count+?, adversary_class=COALESCE(NULLIF(?,''),adversary_class), title=? WHERE id=?`,
		sev, status, now, conf, string(e), string(g), in.EventCount, in.AdversaryClass, in.Title, cur.ID)
	return cur.ID, false, err
}

func uniq(xs []string) []string {
	m := map[string]bool{}
	out := []string{}
	for _, x := range xs {
		if x != "" && !m[x] {
			m[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func capList(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

const incCols = `id,title,severity,status,COALESCE(first_seen,''),COALESCE(last_seen,''),COALESCE(confidence,0),COALESCE(owner,''),campaign_key,COALESCE(adversary_class,''),COALESCE(entities,'[]'),COALESCE(signals,'[]'),event_count`

func scanIncident(sc interface{ Scan(...any) error }) (Incident, error) {
	var i Incident
	var e, g string
	err := sc.Scan(&i.ID, &i.Title, &i.Severity, &i.Status, &i.FirstSeen, &i.LastSeen, &i.Confidence, &i.Owner, &i.CampaignKey, &i.AdversaryClass, &e, &g, &i.EventCount)
	json.Unmarshal([]byte(e), &i.Entities)
	json.Unmarshal([]byte(g), &i.Signals)
	return i, err
}

func (s *Store) Incidents(status string, limit int) ([]Incident, error) {
	q := `SELECT ` + incCols + ` FROM incidents`
	var args []any
	if status != "" {
		q += ` WHERE status=?`
		args = append(args, status)
	}
	q += ` ORDER BY last_seen DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Incident
	for rows.Next() {
		i, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, nil
}

func (s *Store) Incident(id int64) (Incident, error) {
	return scanIncident(s.DB.QueryRow(`SELECT `+incCols+` FROM incidents WHERE id=?`, id))
}

func (s *Store) SetIncidentStatus(id int64, status, owner string) error {
	_, err := s.DB.Exec(`UPDATE incidents SET status=?, owner=COALESCE(NULLIF(?,''),owner) WHERE id=?`, status, owner, id)
	return err
}

func (s *Store) AddEvidence(incident int64, typ, ref, hash string) {
	s.DB.Exec(`INSERT INTO incident_evidence(incident_id,evidence_type,object_ref,redaction_status,hash,created_at) VALUES(?,?,?,?,?,?)`, incident, typ, ref, "redacted", hash, ts(time.Now()))
}

type Evidence struct {
	ID        int64  `json:"id"`
	Type      string `json:"evidence_type"`
	Ref       string `json:"object_ref"`
	Redaction string `json:"redaction_status"`
	Hash      string `json:"hash"`
	CreatedAt string `json:"created_at"`
}

func (s *Store) Evidence(incident int64) ([]Evidence, error) {
	rows, err := s.DB.Query(`SELECT id,evidence_type,object_ref,redaction_status,COALESCE(hash,''),created_at FROM incident_evidence WHERE incident_id=? ORDER BY id DESC LIMIT 200`, incident)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Evidence
	for rows.Next() {
		var e Evidence
		rows.Scan(&e.ID, &e.Type, &e.Ref, &e.Redaction, &e.Hash, &e.CreatedAt)
		out = append(out, e)
	}
	return out, nil
}

// ---- actions ----

type Action struct {
	ID             int64    `json:"id"`
	IncidentID     int64    `json:"incident_id"`
	ActionType     string   `json:"action_type"` // block | tarpit | deceive | rate_limit | challenge
	Target         string   `json:"target"`      // entity key
	TTL            int      `json:"ttl"`
	Tier           string   `json:"tier"`
	Status         string   `json:"status"` // proposed | approved | executed | rolled_back | rejected
	ProposedBy     string   `json:"proposed_by"`
	Approvals      []string `json:"approvals"`
	Reason         string   `json:"reason"`
	IdempotencyKey string   `json:"idempotency_key,omitempty"`
	FeedEntryID    string   `json:"feed_entry_id,omitempty"`
	CreatedAt      string   `json:"created_at"`
	UpdatedAt      string   `json:"updated_at"`
}

func (s *Store) CreateAction(a Action) (Action, error) {
	if a.IdempotencyKey != "" {
		if ex, err := s.actionBy(`idempotency_key=?`, a.IdempotencyKey); err == nil {
			return ex, nil
		}
	}
	now := ts(time.Now())
	ap, _ := json.Marshal([]string{})
	var idem any
	if a.IdempotencyKey != "" {
		idem = a.IdempotencyKey
	}
	r, err := s.DB.Exec(`INSERT INTO security_actions(incident_id,action_type,target,ttl,tier,status,proposed_by,approvals,reason,idempotency_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.IncidentID, a.ActionType, a.Target, a.TTL, a.Tier, "proposed", a.ProposedBy, string(ap), a.Reason, idem, now, now)
	if err != nil {
		return a, err
	}
	id, _ := r.LastInsertId()
	return s.ActionByID(id)
}

const actCols = `id,COALESCE(incident_id,0),action_type,target,COALESCE(ttl,0),COALESCE(tier,''),status,COALESCE(proposed_by,''),COALESCE(approvals,'[]'),COALESCE(reason,''),COALESCE(idempotency_key,''),COALESCE(feed_entry_id,''),created_at,updated_at`

func (s *Store) actionBy(where string, arg any) (Action, error) {
	var a Action
	var ap string
	err := s.DB.QueryRow(`SELECT `+actCols+` FROM security_actions WHERE `+where, arg).Scan(&a.ID, &a.IncidentID, &a.ActionType, &a.Target, &a.TTL, &a.Tier, &a.Status, &a.ProposedBy, &ap, &a.Reason, &a.IdempotencyKey, &a.FeedEntryID, &a.CreatedAt, &a.UpdatedAt)
	json.Unmarshal([]byte(ap), &a.Approvals)
	return a, err
}

func (s *Store) ActionByID(id int64) (Action, error) { return s.actionBy(`id=?`, id) }

func (s *Store) UpdateAction(a Action) error {
	ap, _ := json.Marshal(a.Approvals)
	_, err := s.DB.Exec(`UPDATE security_actions SET status=?, approvals=?, feed_entry_id=?, updated_at=? WHERE id=?`, a.Status, string(ap), a.FeedEntryID, ts(time.Now()), a.ID)
	return err
}

func (s *Store) Actions(incident int64, limit int) ([]Action, error) {
	q := `SELECT id FROM security_actions`
	var args []any
	if incident > 0 {
		q += ` WHERE incident_id=?`
		args = append(args, incident)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	var out []Action
	for _, id := range ids {
		if a, err := s.ActionByID(id); err == nil {
			out = append(out, a)
		}
	}
	return out, nil
}

// ---- backtests ----

func (s *Store) SaveBacktest(policyRef, window string, hits, fp int, result any) (int64, error) {
	b, _ := json.Marshal(result)
	r, err := s.DB.Exec(`INSERT INTO backtest_runs(policy_ref,dataset_window,hits,est_false_positives,result,created_at) VALUES(?,?,?,?,?,?)`, policyRef, window, hits, fp, string(b), ts(time.Now()))
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}
