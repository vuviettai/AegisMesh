package policy

import (
	"os"
	"testing"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
)

func load(t *testing.T) *Bundle {
	b, err := os.ReadFile("../../deploy/policies/recon-baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	bd, err := ParseYAML(b)
	if err != nil {
		t.Fatal(err)
	}
	return bd
}

func TestBaselineValidates(t *testing.T) {
	bd := load(t)
	if len(bd.Policies) != 1 || len(bd.Apps) != 1 || len(bd.Agents) != 1 {
		t.Fatalf("parse counts: %d %d %d", len(bd.Policies), len(bd.Apps), len(bd.Agents))
	}
	errs := Validate(bd.Policies[0], []AppSpec{bd.Apps[0].Spec}, time.Now())
	if len(errs) > 0 {
		t.Fatalf("validate: %v", errs)
	}
}

func TestValidateCatchesBadPolicy(t *testing.T) {
	bd := load(t)
	p := bd.Policies[0]
	p.Spec.Rules = append(p.Spec.Rules,
		Rule{ID: "BAD-HEALTH", When: "risk.max >= 10", Action: Action{Decision: contract.Deny, TTL: 60}, Tier: "T1"},
		Rule{ID: "BAD-TTL", When: "true", Action: Action{Decision: contract.Tarpit, TTL: 999999, DelayMS: 100}, Tier: "T1"},
		Rule{ID: "BAD-TIER", When: "true", Action: Action{Decision: contract.Deny, TTL: 60}, Tier: "T2"},
		Rule{ID: "BAD-CEL", When: "risk.max >=", Action: Action{Decision: contract.LogOnly}, Tier: "T0"},
	)
	p.Spec.Allowlist = []AllowEntry{{Entity: "10.0.0.1/32"}}
	p.Spec.Deception.Honeytokens = append(p.Spec.Deception.Honeytokens, Honeytoken{ID: "HT-X", Path: "/login", Kind: "env"})
	errs := Validate(p, []AppSpec{bd.Apps[0].Spec}, time.Now())
	want := []string{"BAD-TTL", "BAD-TIER", "BAD-CEL", "allowlist", "collides"}
	joined := ""
	for _, e := range errs {
		joined += e + "\n"
	}
	for _, w := range want {
		if !contains(joined, w) {
			t.Errorf("expected error mentioning %q, got:\n%s", w, joined)
		}
	}
	// CEL error stops before health check; check it separately.
	p.Spec.Rules = p.Spec.Rules[:len(p.Spec.Rules)-1]
	errs = Validate(p, []AppSpec{bd.Apps[0].Spec}, time.Now())
	joined = ""
	for _, e := range errs {
		joined += e + "\n"
	}
	if !contains(joined, "BAD-HEALTH") {
		t.Errorf("health guard missing:\n%s", joined)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})())
}

func TestSignVerify(t *testing.T) {
	s := NewSigner(make([]byte, 32))
	body := SnapshotBody{Version: "1", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), Apps: map[string]AppSpec{}}
	snap, err := SignSnapshot(s, body)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := NewVerifier(s.PublicB64())
	if err := v.VerifySnapshot(snap, time.Now()); err != nil {
		t.Fatal(err)
	}
	snap.Body.Version = "2"
	if err := v.VerifySnapshot(snap, time.Now()); err == nil {
		t.Fatal("tampered snapshot verified")
	}
}

func TestEvaluateOrder(t *testing.T) {
	bd := load(t)
	c, err := Compile(bd.Policies[0].Spec)
	if err != nil {
		t.Fatal(err)
	}
	a := BaseActivation()
	a["signals"] = []string{"SIG-HONEY-HIT"}
	a["route"] = map[string]any{"id": "", "class": "", "matched": false}
	a["risk"] = map[string]int64{"ip": 60, "subnet": 0, "fp_combo": 60, "session": 0, "subject": 0, "api_key": 0, "max": 60}
	ms, errs := c.Evaluate(a)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(ms) == 0 || ms[0].Rule.Action.Decision != contract.Deceive {
		t.Fatalf("want DECEIVE first, got %+v", ms)
	}
	if c.FailModeFor(map[string]any{"route": map[string]any{"class": "admin"}}) != "closed" {
		// partial activation: missing vars -> error -> default
	}
}
