package risk

import (
	"testing"
	"time"
)

func TestAddDedupDecay(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	s := NewStore(0)
	s.SetClock(func() time.Time { return now })
	s.Add("ip:a", "SIG-SENSITIVE-PROBE", 15, "p1", time.Minute)
	s.Add("ip:a", "SIG-SENSITIVE-PROBE", 15, "p1", time.Minute) // dup
	s.Add("ip:a", "SIG-SENSITIVE-PROBE", 15, "p2", time.Minute)
	if sc, sigs := s.Score("ip:a"); sc != 30 || len(sigs) != 1 {
		t.Fatalf("score %d sigs %v", sc, sigs)
	}
	now = now.Add(10 * time.Minute) // one half-life for ip
	if sc, _ := s.Score("ip:a"); sc != 15 {
		t.Fatalf("decayed score %d", sc)
	}
	s.Add("ip:a", "SIG-HONEY-HIT", 200, "", 0)
	if sc, _ := s.Score("ip:a"); sc != 100 {
		t.Fatalf("cap %d", sc)
	}
	now = now.Add(5 * time.Hour)
	if n := s.Sweep(); n != 1 {
		t.Fatalf("sweep %d", n)
	}
}
