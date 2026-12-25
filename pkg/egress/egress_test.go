package egress

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"aegismesh.local/aegismesh/pkg/policy"
)

func TestCCCD(t *testing.T) {
	for _, s := range []string{"001099012345", "079203001234", "036185000111"} {
		if !ValidCCCD(s) {
			t.Errorf("%s should be valid", s)
		}
	}
	for _, s := range []string{"003099012345", "999099012345", "001299012345", "12345678901"} {
		if ValidCCCD(s) {
			t.Errorf("%s should be invalid", s)
		}
	}
}

func TestInspect(t *testing.T) {
	in := NewInspector("salt", []string{"CANARY-REC-7f3a91"})
	p := policy.EgressProfile{Detectors: []string{"EGR-SECRET", "EGR-STACK", "EGR-PII-VN", "EGR-CANARY-ECHO"},
		Actions: map[string]string{"EGR-PII-VN": "mask"}}
	r := in.Inspect(p, "application/json", []byte(`{"name":"A","cccd":"001099012345","phone":"0912345678","note":"CANARY-REC-7f3a91"}`))
	if r.Block || r.Mask || len(r.Findings) != 2 {
		t.Fatalf("findings %+v", r.Findings)
	}
	if strings.Contains(string(r.Body), "001099012345") || strings.Contains(string(r.Body), "0912345678") {
		t.Fatalf("not masked: %s", r.Body)
	}
	r = in.Inspect(p, "text/html", []byte("<pre>Traceback (most recent call last):\n  File x</pre>"))
	if !r.Mask {
		t.Fatal("stack trace not masked")
	}
	r = in.Inspect(p, "text/plain", []byte("db: postgres://svc:hunter22@10.0.0.5/prod"))
	if !r.Block {
		t.Fatal("secret not blocked")
	}
	for _, f := range r.Findings {
		if strings.Contains(f.SampleHash, "hunter") {
			t.Fatal("value leaked")
		}
	}
	// Ordinary JSON: no findings.
	r = in.Inspect(p, "application/json", []byte(`{"items":[{"id":1,"title":"hello","count":123456789012}]}`))
	if len(r.Findings) != 0 {
		t.Fatalf("false positive %+v", r.Findings)
	}
}

func TestBufferedWriterBlocks(t *testing.T) {
	rec := httptest.NewRecorder()
	bw := NewBufferedWriter(rec, 1024, func(status int, h http.Header, body []byte, tr bool) (int, []byte) {
		if strings.Contains(string(body), "SECRET") {
			return 500, GenericError
		}
		return status, body
	})
	bw.Header().Set("Content-Type", "application/json")
	bw.WriteHeader(200)
	bw.Write([]byte(`{"k":"SECRET"}`))
	bw.Close()
	if rec.Code != 500 || rec.Body.String() != string(GenericError) {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	// Large body: prefix is scanned, rest streams.
	rec = httptest.NewRecorder()
	bw = NewBufferedWriter(rec, 8, func(status int, h http.Header, body []byte, tr bool) (int, []byte) { return status, body })
	bw.Header().Set("Content-Type", "text/plain")
	bw.Write([]byte("0123456789abcdef"))
	bw.Close()
	if rec.Body.String() != "0123456789abcdef" {
		t.Fatalf("stream: %q", rec.Body.String())
	}
}
