package engine

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/policy"
	"aegismesh.local/aegismesh/pkg/pseudo"
)

func testEngine(t *testing.T, mode contract.Mode) *Engine {
	t.Helper()
	b, err := os.ReadFile("../../deploy/policies/recon-baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	bd, err := policy.ParseYAML(b)
	if err != nil {
		t.Fatal(err)
	}
	p := bd.Policies[0]
	p.Spec.Mode = mode
	body := policy.Build(policy.BuildInput{Version: "t1", Policy: p, Apps: []policy.AppSpec{bd.Apps[0].Spec},
		Agents:    []policy.VerifiedAgent{{ID: "va-scan", Method: "cidr", CIDRs: []string{"203.0.113.0/24"}, AllowedRoutes: []string{"*"}, ObserveOnly: true, ExpiresAt: time.Now().Add(time.Hour)}},
		PseudoKey: pseudo.Key{ID: "k1", Secret: "c2VjcmV0"}, CanarySecret: "canary"})
	s := policy.NewSigner(make([]byte, 32))
	snap, _ := policy.SignSnapshot(s, body)
	e := New(Options{GatewayID: "gw-test"})
	if err := e.Load(&snap); err != nil {
		t.Fatal(err)
	}
	return e
}

func req(e *Engine, ip, path, ua string, hdr map[string]string) (*Prepared, contract.DecisionResponse) {
	h := http.Header{}
	h.Set("User-Agent", ua)
	h.Set("Accept", "text/html")
	h.Set("Accept-Language", "vi")
	h.Set("Accept-Encoding", "gzip")
	for k, v := range hdr {
		h.Set(k, v)
	}
	p := e.Prepare(Input{AppID: "demo-portal", Method: "GET", Path: path, Proto: "HTTP/1.1", Header: h, RemoteAddr: ip + ":5555"})
	return p, e.Decide(p)
}

const browser = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Firefox/120.0 Safari/537.36"

func TestNormalBrowsingAllowed(t *testing.T) {
	e := testEngine(t, contract.ModeEnforce)
	for _, path := range []string{"/", "/about", "/static/app.css", "/api/citizens/12", "/healthz"} {
		p, d := req(e, "198.51.100.7", path, browser, nil)
		if d.Decision != contract.Allow {
			t.Errorf("%s: %s (%s) signals=%v", path, d.Decision, d.ReasonCode, p.Req.LocalRisk.Signals)
		}
		e.Observe(p, 200)
	}
}

func TestHoneytokenThenDeceive(t *testing.T) {
	e := testEngine(t, contract.ModeEnforce)
	p, _ := req(e, "198.51.100.9", "/.env", "python-requests/2.31", nil)
	if p.Honeytoken == nil || p.Req.PathClass != contract.PathClassHoneytoken {
		t.Fatalf("honeytoken not detected: %+v", p.Req.PathClass)
	}
	// Next request from the same IP to a real page is deceived (labyrinth).
	_, d := req(e, "198.51.100.9", "/about", "python-requests/2.31", nil)
	if d.Decision != contract.Deceive || d.RuleID != "R-HONEY-001" {
		t.Fatalf("want DECEIVE by R-HONEY-001, got %s %s", d.Decision, d.ReasonCode)
	}
	// Health stays reachable.
	_, d = req(e, "198.51.100.9", "/healthz", "python-requests/2.31", nil)
	if d.Decision == contract.Deny || d.Decision == contract.Deceive || d.Decision == contract.Tarpit {
		t.Fatalf("health blocked: %s", d.Decision)
	}
}

func TestCanaryReuseDenied(t *testing.T) {
	e := testEngine(t, contract.ModeEnforce)
	p, _ := req(e, "198.51.100.10", "/.env", "curl/8.0", nil)
	rec := httptest.NewRecorder()
	e.ServeDeception(rec, httptest.NewRequest("GET", "/.env", nil), p)
	env := rec.Body.String()
	var key string
	for _, line := range strings.Split(env, "\n") {
		if strings.HasPrefix(line, "PAYMENT_API_KEY=") {
			key = strings.TrimPrefix(line, "PAYMENT_API_KEY=")
		}
	}
	if key == "" {
		t.Fatal("no canary in env")
	}
	// Attacker rotates IP and UA, reuses the stolen key.
	p2, d := req(e, "192.0.2.77", "/api/me", browser, map[string]string{"Authorization": "Bearer " + key})
	if len(p2.CanaryIDs) != 1 || d.Decision != contract.Deny || d.RuleID != "R-CANARY-001" {
		t.Fatalf("canary reuse: ids=%v decision=%s %s", p2.CanaryIDs, d.Decision, d.ReasonCode)
	}
}

func TestShadowModeDoesNotEnforce(t *testing.T) {
	e := testEngine(t, contract.ModeShadow)
	req(e, "198.51.100.11", "/.env", "curl/8.0", nil)
	_, d := req(e, "198.51.100.11", "/about", "curl/8.0", nil)
	if d.Decision != contract.LogOnly || d.IntendedDecision != contract.Deceive {
		t.Fatalf("shadow: got %s intended %s", d.Decision, d.IntendedDecision)
	}
	// admin class is enforce via route_modes.
	_, d = req(e, "198.51.100.11", "/admin/users", "curl/8.0", nil)
	if d.Decision != contract.Deny || d.Mode != contract.ModeEnforce {
		t.Fatalf("admin enforce: %s %s", d.Decision, d.Mode)
	}
}

func TestProbeEscalation(t *testing.T) {
	e := testEngine(t, contract.ModeEnforce)
	var d contract.DecisionResponse
	for _, path := range []string{"/.git/config", "/wp-admin/", "/actuator/env", "/server-status", "/backup.zip"} {
		var p *Prepared
		p, d = req(e, "198.51.100.12", path, "Mozilla/5.0 zgrab/0.x", nil)
		e.Observe(p, 404)
	}
	if d.IntendedDecision.Severity() < contract.Tarpit.Severity() {
		t.Fatalf("probing not escalated: %s risk=%d sigs=%v", d.IntendedDecision, d.RiskScore, d.Signals)
	}
}

func TestVerifiedScannerObserveOnly(t *testing.T) {
	e := testEngine(t, contract.ModeEnforce)
	req(e, "203.0.113.5", "/.env", "nuclei", nil)
	p, d := req(e, "203.0.113.5", "/about", "nuclei", nil)
	if p.Agent == nil || d.Decision != contract.LogOnly {
		t.Fatalf("authorized scanner: agent=%v decision=%s", p.Agent, d.Decision)
	}
}

func TestTrustedProxyXFF(t *testing.T) {
	_, trusted, _ := net_ParseCIDR("10.0.0.0/8")
	if ip := ResolveClientIP("10.1.1.1:80", "1.2.3.4, 10.2.2.2", trusted); ip != "1.2.3.4" {
		t.Fatalf("got %s", ip)
	}
	if ip := ResolveClientIP("8.8.8.8:80", "1.2.3.4", trusted); ip != "8.8.8.8" {
		t.Fatalf("untrusted peer XFF honored: %s", ip)
	}
}

func TestCommonFingerprintNotContaminated(t *testing.T) {
	e := testEngine(t, contract.ModeEnforce)
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		req(e, ip, "/", browser, nil) // same browser fp, clean
	}
	req(e, "192.0.2.66", "/.env", browser, nil) // one client with the common fp hits a honeytoken
	_, d := req(e, "192.0.2.4", "/about", browser, nil)
	if d.Decision != contract.Allow {
		t.Fatalf("clean client with common fp got %s (%s) sigs=%v", d.Decision, d.ReasonCode, d.Signals)
	}
	// A rare fp (scanner tooling) does propagate to a new IP.
	req(e, "198.51.100.200", "/.env", "Go-http-client/1.1", nil)
	_, d = req(e, "198.51.100.201", "/about", "Go-http-client/1.1", nil)
	if d.Decision != contract.Deceive {
		t.Fatalf("rare fp should propagate: %s", d.Decision)
	}
}
