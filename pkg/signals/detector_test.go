package signals

import (
	"fmt"
	"testing"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
)

func ev(t time.Time, ip, fp, path string, matched bool, status int) contract.AccessEvent {
	return contract.AccessEvent{EventID: fmt.Sprint(t.UnixNano()), Timestamp: t, PathNormHash: path, RouteMatched: matched, Status: status,
		Client: contract.EventClient{IPPseudo: ip, FPCombo: fp}}
}

func TestDistributedFPPropagation(t *testing.T) {
	d := New()
	t0 := time.Unix(1_700_000_000, 0)
	d.SetClock(func() time.Time { return t0 })
	// 4 IPs, same fp, each probing 25 unmatched paths quickly.
	for i := 0; i < 4; i++ {
		ip := fmt.Sprint("ip", i)
		for j := 0; j < 25; j++ {
			d.Process(ev(t0.Add(time.Duration(j)*time.Second), ip, "scannerfp", fmt.Sprint("p", j), false, 404))
		}
	}
	sc, sigs := d.Risk.Score("fp:scannerfp")
	if sc < 60 {
		t.Fatalf("fp score %d %v", sc, sigs)
	}
	// A new IP with that fp would inherit via feed risk on fp:...
	ups := d.RiskUpdates(20)
	found := false
	for _, u := range ups {
		if u.EntityKey == "fp:scannerfp" && u.Score >= 60 {
			found = true
		}
	}
	if !found {
		t.Fatalf("no feed update for fp: %+v", ups)
	}
}

func TestIDEnumeration(t *testing.T) {
	d := New()
	t0 := time.Unix(1_700_000_000, 0)
	d.SetClock(func() time.Time { return t0 })
	var hints []IncidentHint
	d.OnIncident = func(h IncidentHint) { hints = append(hints, h) }
	for i := 0; i < 20; i++ {
		e := ev(t0.Add(time.Duration(i)*500*time.Millisecond), "ipA", "fpA", "/api/citizens/{n}", true, 200)
		e.RouteID, e.ResourceID = "api-citizen", fmt.Sprint(1000+i)
		e.Identity.SubjectHash = "subj1"
		d.Process(e)
	}
	if _, sigs := d.Risk.Score("subject:subj1"); !contains(sigs, "SIG-ID-ENUM") {
		t.Fatalf("enum not detected: %v", sigs)
	}
}

func TestTimingAgent(t *testing.T) {
	d := New()
	t0 := time.Unix(1_700_000_000, 0)
	d.SetClock(func() time.Time { return t0 })
	gaps := []float64{4, 5.5, 3.8, 6, 4.4, 5.1, 4.9}
	tt := t0
	for i, g := range gaps {
		tt = tt.Add(time.Duration(g * float64(time.Second)))
		e := ev(tt, "ipB", "fpB", fmt.Sprint("/api/x", i), true, 200)
		e.PathClass = "api"
		d.Process(e)
	}
	if _, sigs := d.Risk.Score("ip:ipB"); !contains(sigs, "SIG-TIMING-AGENT") {
		t.Fatalf("timing not detected: %v", sigs)
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
