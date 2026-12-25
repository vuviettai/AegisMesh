package feed

import (
	"testing"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/policy"
)

func TestIssuerChecksAndNodeApply(t *testing.T) {
	s := policy.NewSigner(make([]byte, 32))
	is := NewIssuer(s, 0, 3, nil)
	if _, err := is.Issue(contract.FeedEntry{Kind: "decision", EntityKey: "ip:x", Action: contract.Deny, TTLSeconds: 999999, ReasonCode: "r", Source: "behavior-detector"}); err == nil {
		t.Fatal("ttl beyond T1 accepted")
	}
	if _, err := is.Issue(contract.FeedEntry{Kind: "decision", EntityKey: "ip:x", Action: contract.Deny, TTLSeconds: 60, ReasonCode: "r", Source: "ai-orchestrator"}); err == nil {
		t.Fatal("AI issued DENY")
	}
	if _, err := is.Issue(contract.FeedEntry{Kind: "decision", EntityKey: "subnet:x", Action: contract.Deny, TTLSeconds: 60, ReasonCode: "r", Source: "behavior-detector"}); err == nil {
		t.Fatal("T1 subnet block accepted")
	}
	out, err := is.Issue(contract.FeedEntry{Kind: "decision", EntityKey: "ip:x", Action: contract.Tarpit, TTLSeconds: 60, ReasonCode: "r", Source: "behavior-detector"},
		contract.FeedEntry{Kind: "risk", EntityKey: "fp:y", Score: 70, Signals: []string{"SIG-404-BURST"}, TTLSeconds: 60, ReasonCode: "r", Source: "behavior-detector"})
	if err != nil || len(out) != 2 {
		t.Fatal(err)
	}
	v, _ := policy.NewVerifier(s.PublicB64())
	ns := NewNodeStore(v)
	b := is.Since(0)
	if err := ns.Apply(b); err != nil {
		t.Fatal(err)
	}
	best, scores, sigs := ns.Lookup([]string{"ip:x", "fp:y"})
	if best == nil || best.Action != contract.Tarpit || scores["fp:y"] != 70 || len(sigs) != 1 {
		t.Fatalf("lookup %+v %v %v", best, scores, sigs)
	}
	b.Entries[0].TTLSeconds = 5 // tamper
	if err := ns.Apply(b); err == nil {
		t.Fatal("tampered batch applied")
	}
	// revoke
	is.Issue(contract.FeedEntry{Kind: "revoke", EntityKey: "ip:x", RevokesID: out[0].ID, TTLSeconds: 60, ReasonCode: "false-positive", Source: "admin"})
	ns.Apply(is.Since(ns.Seq()))
	if best, _, _ := ns.Lookup([]string{"ip:x"}); best != nil {
		t.Fatal("revoke not applied")
	}
	// quota breaker (3/min, already 1 used)
	for i := 0; i < 3; i++ {
		_, err = is.Issue(contract.FeedEntry{Kind: "decision", EntityKey: "ip:q", Action: contract.Deny, TTLSeconds: 60, ReasonCode: "r", Source: "behavior-detector"})
	}
	if err == nil || !is.Tripped() {
		t.Fatal("quota breaker did not trip")
	}
}
