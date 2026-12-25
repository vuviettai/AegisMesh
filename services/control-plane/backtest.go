package main

import (
	"fmt"
	"sort"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/policy"
	"aegismesh.local/aegismesh/pkg/store"
)

// BacktestReport is attached to a policy before publish (§17.1 DoD).
type BacktestReport struct {
	RunID             int64                     `json:"run_id,omitempty"`
	Policy            string                    `json:"policy"`
	Window            string                    `json:"window"`
	Events            int                       `json:"events"`
	Hits              int                       `json:"hits"`
	EstFalsePositives int                       `json:"est_false_positives"`
	ByRule            map[string]int            `json:"by_rule"`
	ByDecision        map[string]int            `json:"by_decision"`
	ByRoute           map[string]map[string]int `json:"by_route"`
	ChangedVsCurrent  int                       `json:"changed_vs_current"`
	LabConfusion      map[string]map[string]int `json:"lab_confusion,omitempty"` // label -> decision -> count
	Caveats           []string                  `json:"caveats"`
}

// backtest replays stored events through the candidate rules. Risk per
// entity type is approximated by the recorded risk.max (events store the
// max only), so results for rules using a specific risk.* key are an upper
// bound. False positives are estimated as CHALLENGE+ decisions on events
// that are lab-labelled legit, or authenticated with no signals and low risk.
func (s *Server) backtest(row store.PolicyRow, window time.Duration) (*BacktestReport, error) {
	bd, err := policy.ParseYAML([]byte(row.Document))
	if err != nil || len(bd.Policies) != 1 {
		return nil, fmt.Errorf("bad policy document: %v", err)
	}
	comp, err := policy.Compile(bd.Policies[0].Spec)
	if err != nil {
		return nil, err
	}
	evs, err := s.st.Events(store.EventQuery{Since: time.Now().Add(-window), Limit: 100_000})
	if err != nil {
		return nil, err
	}
	rep := &BacktestReport{Policy: row.Version, Window: window.String(), Events: len(evs), ByRule: map[string]int{}, ByDecision: map[string]int{},
		ByRoute: map[string]map[string]int{}, LabConfusion: map[string]map[string]int{},
		Caveats: []string{"risk.<entity> approximated by recorded risk.max", "feed-only decisions are not replayed"}}
	for _, e := range evs {
		act := activationFromEvent(&e)
		ms, _ := comp.Evaluate(act)
		dec := contract.Allow
		if len(ms) > 0 {
			r := ms[0].Rule
			dec = r.Action.Decision
			rep.ByRule[r.ID]++
			if dec != contract.LogOnly {
				rep.Hits++
			}
		}
		if e.RouteClass == "health" && dec.Severity() >= contract.Tarpit.Severity() {
			dec = contract.LogOnly
		}
		rep.ByDecision[string(dec)]++
		route := e.RouteID
		if route == "" {
			route = "(unmatched)"
		}
		if rep.ByRoute[route] == nil {
			rep.ByRoute[route] = map[string]int{}
		}
		rep.ByRoute[route][string(dec)]++
		cur := e.IntendedDecision
		if cur == "" {
			cur = e.Decision
		}
		if cur != dec {
			rep.ChangedVsCurrent++
		}
		blocking := dec.Severity() >= contract.Challenge.Severity()
		if blocking && (e.LabLabel == "legit" || (e.LabLabel == "" && e.Authenticated && len(e.Signals) == 0 && e.RiskScore < 20)) {
			rep.EstFalsePositives++
		}
		if e.LabLabel != "" {
			if rep.LabConfusion[e.LabLabel] == nil {
				rep.LabConfusion[e.LabLabel] = map[string]int{}
			}
			rep.LabConfusion[e.LabLabel][string(dec)]++
		}
	}
	return rep, nil
}

func activationFromEvent(e *contract.AccessEvent) policy.Activation {
	a := policy.BaseActivation()
	set := map[string]bool{}
	for _, s := range e.Signals {
		set[s] = true
	}
	for _, s := range e.LocalSignals {
		set[s] = true
	}
	sigs := make([]string, 0, len(set))
	for s := range set {
		sigs = append(sigs, s)
	}
	sort.Strings(sigs)
	r := int64(e.RiskScore)
	a["signals"] = sigs
	a["risk"] = map[string]int64{"ip": r, "subnet": 0, "fp_combo": r, "session": r, "subject": r, "api_key": r, "max": r}
	a["client"] = map[string]any{"verified_agent": e.Client.VerifiedAgentID != "", "ua_family": e.Client.UAFamily, "asn": int64(0), "geo": "", "hosting": false}
	class := e.RouteClass
	if !e.RouteMatched {
		class = "unmatched"
	}
	a["route"] = map[string]any{"id": e.RouteID, "class": class, "matched": e.RouteMatched}
	a["request"] = map[string]any{"method": e.Method, "path_class": e.PathClass, "http_version": "", "body_size": int64(0)}
	ids := e.WAFRuleIDs
	if ids == nil {
		ids = []string{}
	}
	a["waf"] = map[string]any{"anomaly_score": int64(e.WAFAnomalyScore), "rule_ids": ids, "interrupted": false}
	a["identity"] = map[string]any{"authenticated": e.Authenticated, "has_session": e.Identity.SessionHash != ""}
	return a
}
