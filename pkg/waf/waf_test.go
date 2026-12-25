package waf

import (
	"net/http"
	"testing"
)

func TestWAFDetects(t *testing.T) {
	w, err := New(1, 8192, "")
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{"User-Agent": {"Mozilla/5.0"}, "Accept": {"*/*"}}
	clean := w.Inspect("GET", "/api/search?q=hello+world", "HTTP/1.1", h, "demo.local", "1.2.3.4:5555", nil)
	if clean.AnomalyScore != 0 {
		t.Fatalf("clean request scored %d %v", clean.AnomalyScore, clean.RuleIDs)
	}
	sqli := w.Inspect("GET", "/api/search?q=1'%20UNION%20SELECT%20username,password%20FROM%20users--", "HTTP/1.1", h, "demo.local", "1.2.3.4:5555", nil)
	if sqli.AnomalyScore < 5 {
		t.Fatalf("sqli not detected: %+v", sqli)
	}
	trav := w.Inspect("GET", "/api/reports/1?file=../../../../etc/passwd", "HTTP/1.1", h, "demo.local", "1.2.3.4:5555", nil)
	if trav.AnomalyScore < 5 {
		t.Fatalf("traversal not detected: %+v", trav)
	}
	t.Logf("sqli=%v trav=%v", sqli, trav)
}
