package deception

import (
	"strings"
	"testing"
)

func TestCanaryRoundTrip(t *testing.T) {
	c := NewCanary("s3cret")
	id := c.IDFor("ip:abc", "HT-ENV")
	for _, tok := range []string{c.AWSKeyID(id), c.Password(id), c.APIToken(id), c.JWTSecret(id)} {
		ids := c.Find("Authorization: Bearer " + tok + " trailing")
		if len(ids) != 1 || ids[0] != id {
			t.Fatalf("token %s -> %v", tok, ids)
		}
	}
	// Different secret must not verify.
	if ids := NewCanary("other").Find(c.AWSKeyID(id)); len(ids) != 0 {
		t.Fatal("foreign secret verified")
	}
	// Random AKIA-shaped string must not verify.
	if ids := c.Find("AKIAIOSFODNN7EXAMPLE"); len(ids) != 0 {
		t.Fatal("random key verified")
	}
}

func TestHoneytokenAndLabyrinthDeterministic(t *testing.T) {
	r := NewResponder(NewCanary("k"), "/internal-archive", 2, 0)
	_, env := r.Honeytoken("env", "HT-ENV", "ip:a", "/.env")
	if !strings.Contains(string(env), "AWS_ACCESS_KEY_ID=AKIA") {
		t.Fatal("env missing canary")
	}
	if ids := r.Canary.Find(string(env)); len(ids) < 3 {
		t.Fatalf("expected several canaries, got %d", len(ids))
	}
	_, a := r.Labyrinth("/internal-archive/x", "ip:a")
	_, b := r.Labyrinth("/internal-archive/x", "ip:b")
	if string(a) != string(b) {
		t.Fatal("labyrinth must be deterministic per path")
	}
	if strings.Contains(string(a), "http://") || strings.Contains(string(a), "https://") || strings.Contains(string(a), "<script") {
		t.Fatal("labyrinth must not link out or contain scripts")
	}
}
