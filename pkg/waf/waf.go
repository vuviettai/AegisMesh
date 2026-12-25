// Package waf wraps Coraza + OWASP CRS in detection-only mode. It reports
// matched rule ids and a CRS-style anomaly score; blocking is decided by the
// policy engine, never by the WAF alone (§2.1).
package waf

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

type WAF struct {
	w         coraza.WAF
	bodyLimit int
}

type Result struct {
	RuleIDs      []string
	AnomalyScore int
}

// New builds a CRS-backed WAF. paranoia 1..4; bodyLimit bytes of body to inspect.
func New(paranoia, bodyLimit int, extraDirectives string) (*WAF, error) {
	if paranoia < 1 {
		paranoia = 1
	}
	if bodyLimit <= 0 {
		bodyLimit = 64 * 1024
	}
	dirs := fmt.Sprintf(`
Include @coraza.conf-recommended
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit %d
SecRequestBodyInMemoryLimit %d
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecAuditEngine Off
Include @crs-setup.conf.example
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"
Include @owasp_crs/*.conf
%s
`, bodyLimit, bodyLimit, paranoia, extraDirectives)
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(dirs))
	if err != nil {
		return nil, err
	}
	return &WAF{w: w, bodyLimit: bodyLimit}, nil
}

func severityScore(s types.RuleSeverity) int {
	switch s {
	case types.RuleSeverityEmergency, types.RuleSeverityAlert, types.RuleSeverityCritical:
		return 5
	case types.RuleSeverityError:
		return 4
	case types.RuleSeverityWarning:
		return 3
	case types.RuleSeverityNotice:
		return 2
	}
	return 0
}

// Inspect evaluates request line, headers and an optional body prefix.
func (w *WAF) Inspect(method, uri, proto string, h http.Header, host, remoteAddr string, body []byte) Result {
	tx := w.w.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		tx.Close()
	}()
	cip, cport := splitHostPort(remoteAddr)
	tx.ProcessConnection(cip, cport, "", 0)
	tx.ProcessURI(uri, method, proto)
	for k, vs := range h {
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	if host != "" {
		tx.AddRequestHeader("Host", host)
		tx.SetServerName(host)
	}
	tx.ProcessRequestHeaders()
	if len(body) > 0 {
		if len(body) > w.bodyLimit {
			body = body[:w.bodyLimit]
		}
		tx.WriteRequestBody(body)
	}
	tx.ProcessRequestBody()
	var res Result
	seen := map[int]bool{}
	for _, m := range tx.MatchedRules() {
		r := m.Rule()
		id := r.ID()
		// Skip CRS bookkeeping rules (9xx0xx setup / 949/959 evaluation / 980 reporting).
		if id < 911000 || id >= 949000 || id%1000 < 100 || seen[id] { // xxx0xx = paranoia-level skip markers
			continue
		}
		seen[id] = true
		res.RuleIDs = append(res.RuleIDs, strconv.Itoa(id))
		res.AnomalyScore += severityScore(r.Severity())
	}
	return res
}

func splitHostPort(a string) (string, int) {
	h, p, err := net.SplitHostPort(a)
	if err != nil {
		return a, 0
	}
	n, _ := strconv.Atoi(p)
	return strings.Trim(h, "[]"), n
}
