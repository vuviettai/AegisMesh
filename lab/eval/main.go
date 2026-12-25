// Command eval computes detection metrics for an Attack Lab run from the
// control plane's labelled AccessEvents (§10.5, §14): detection rate per
// adversary class, requests-to-detect, false positives on legit sessions,
// and actual enforcement. Writes JSON, Markdown and an HTML report.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
)

var strong = map[contract.Decision]bool{contract.RateLimit: true, contract.Challenge: true, contract.Tarpit: true, contract.Deceive: true, contract.Deny: true}

func detectedEvent(e contract.AccessEvent) bool {
	if strong[e.IntendedDecision] || strong[e.Decision] {
		return true
	}
	for _, s := range e.LocalSignals {
		if s == "SIG-HONEY-HIT" || s == "SIG-CANARY-USE" || s == "SIG-HIDDEN-LINK" {
			return true
		}
	}
	for _, f := range e.EgressFindings { // leak caught on the way out
		if f.FindingType == "secret" || f.FindingType == "stack_trace" || f.FindingType == "canary_echo" {
			return true
		}
	}
	return false
}

type SessionResult struct {
	Label            string         `json:"label"`
	Class            string         `json:"class"`
	Requests         int            `json:"requests"`
	Detected         bool           `json:"detected"`
	RequestsToDetect int            `json:"requests_to_detect,omitempty"`
	SecondsToDetect  float64        `json:"seconds_to_detect,omitempty"`
	IPs              int            `json:"ips"`
	IPsDetected      int            `json:"ips_detected"`
	Enforced         map[string]int `json:"enforced"` // actual decisions != ALLOW
	Intended         map[string]int `json:"intended"`
	Signals          []string       `json:"signals"`
	FalsePositive    bool           `json:"false_positive,omitempty"`
}

type ClassResult struct {
	Class             string  `json:"class"`
	Sessions          int     `json:"sessions"`
	Detected          int     `json:"detected"`
	DetectionRate     float64 `json:"detection_rate"`
	MedianReqToDetect float64 `json:"median_requests_to_detect"`
	IPCoverage        float64 `json:"ip_coverage"`
	FalsePositives    int     `json:"false_positives,omitempty"`
	Requests          int     `json:"requests"`
	Enforced          int     `json:"enforced_requests"`
}

type Report struct {
	Gateway   string             `json:"gateway"`
	Generated time.Time          `json:"generated"`
	Events    int                `json:"events"`
	Classes   []ClassResult      `json:"classes"`
	Sessions  []SessionResult    `json:"sessions"`
	Incidents []map[string]any   `json:"incidents"`
	Targets   map[string]float64 `json:"targets"`
}

func get(base, token, path string, v any) error {
	req, _ := http.NewRequest("GET", strings.TrimSuffix(base, "/")+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

func main() {
	cp := flag.String("cp", "http://127.0.0.1:8480", "control plane")
	token := flag.String("token", os.Getenv("AEGIS_ADMIN_TOKEN"), "admin token")
	minutes := flag.Int("minutes", 30, "event window")
	gateway := flag.String("gateway", "", "only events from this gateway id")
	outDir := flag.String("out", "eval/reports", "output dir")
	name := flag.String("name", "", "report name (default: gateway)")
	flag.Parse()

	var evResp struct{ Items []contract.AccessEvent }
	if err := get(*cp, *token, fmt.Sprintf("/api/v1/events?minutes=%d&limit=200000", *minutes), &evResp); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var incResp struct{ Items []map[string]any }
	get(*cp, *token, "/api/v1/incidents", &incResp)

	bySess := map[string][]contract.AccessEvent{}
	n := 0
	for _, e := range evResp.Items {
		if e.LabLabel == "" || (*gateway != "" && e.GatewayID != *gateway) {
			continue
		}
		n++
		bySess[e.LabLabel] = append(bySess[e.LabLabel], e)
	}
	rep := Report{Gateway: *gateway, Generated: time.Now(), Events: n, Incidents: incResp.Items,
		Targets: map[string]float64{"A1": 0.99, "A2": 0.90, "A3": 0.80, "legit_fp_max": 0.001}}
	classAgg := map[string]*ClassResult{}
	reqToDetect := map[string][]int{}
	ipsTotal, ipsDet := map[string]int{}, map[string]int{}
	for label, evs := range bySess {
		sort.Slice(evs, func(i, j int) bool { return evs[i].Timestamp.Before(evs[j].Timestamp) })
		class, _, _ := strings.Cut(label, "#")
		sr := SessionResult{Label: label, Class: class, Requests: len(evs), Enforced: map[string]int{}, Intended: map[string]int{}}
		ips := map[string]bool{}
		ipDet := map[string]bool{}
		sigs := map[string]bool{}
		for i, e := range evs {
			ips[e.Client.IPPseudo] = true
			if e.Decision != contract.Allow {
				sr.Enforced[string(e.Decision)]++
			}
			if e.IntendedDecision != "" && e.IntendedDecision != contract.Allow {
				sr.Intended[string(e.IntendedDecision)]++
			}
			for _, s := range e.Signals {
				sigs[s] = true
			}
			for _, s := range e.LocalSignals {
				sigs[s] = true
			}
			if detectedEvent(e) {
				ipDet[e.Client.IPPseudo] = true
				if !sr.Detected {
					sr.Detected = true
					sr.RequestsToDetect = i + 1
					sr.SecondsToDetect = e.Timestamp.Sub(evs[0].Timestamp).Seconds()
				}
			}
			if class == "legit" && (e.IntendedDecision.Severity() >= contract.Challenge.Severity() || e.Decision.Severity() >= contract.Challenge.Severity()) {
				sr.FalsePositive = true
			}
		}
		sr.IPs, sr.IPsDetected = len(ips), len(ipDet)
		for s := range sigs {
			sr.Signals = append(sr.Signals, s)
		}
		sort.Strings(sr.Signals)
		rep.Sessions = append(rep.Sessions, sr)
		c := classAgg[class]
		if c == nil {
			c = &ClassResult{Class: class}
			classAgg[class] = c
		}
		c.Sessions++
		c.Requests += sr.Requests
		for _, v := range sr.Enforced {
			c.Enforced += v
		}
		if sr.Detected {
			c.Detected++
			reqToDetect[class] = append(reqToDetect[class], sr.RequestsToDetect)
		}
		if sr.FalsePositive {
			c.FalsePositives++
		}
		ipsTotal[class] += sr.IPs
		ipsDet[class] += sr.IPsDetected
	}
	for cls, c := range classAgg {
		if c.Sessions > 0 {
			c.DetectionRate = float64(c.Detected) / float64(c.Sessions)
		}
		if r := reqToDetect[cls]; len(r) > 0 {
			sort.Ints(r)
			c.MedianReqToDetect = float64(r[len(r)/2])
		}
		if ipsTotal[cls] > 0 {
			c.IPCoverage = float64(ipsDet[cls]) / float64(ipsTotal[cls])
		}
		rep.Classes = append(rep.Classes, *c)
	}
	sort.Slice(rep.Classes, func(i, j int) bool { return rep.Classes[i].Class < rep.Classes[j].Class })
	sort.Slice(rep.Sessions, func(i, j int) bool { return rep.Sessions[i].Label < rep.Sessions[j].Label })

	nm := *name
	if nm == "" {
		nm = *gateway
	}
	if nm == "" {
		nm = "all"
	}
	os.MkdirAll(*outDir, 0o755)
	b, _ := json.MarshalIndent(rep, "", "  ")
	os.WriteFile(filepath.Join(*outDir, nm+".json"), b, 0o644)
	md := markdown(rep, nm)
	os.WriteFile(filepath.Join(*outDir, nm+".md"), []byte(md), 0o644)
	os.WriteFile(filepath.Join(*outDir, nm+".html"), []byte(htmlReport(rep, nm)), 0o644)
	fmt.Print(md)
}

func pct(f float64) string { return fmt.Sprintf("%.0f%%", f*100) }

func markdown(r Report, name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Attack Lab — %s (%s)\n\n%d labelled events, %d incidents\n\n", name, r.Generated.Format("2006-01-02 15:04"), r.Events, len(r.Incidents))
	b.WriteString("| Class | Sessions | Detected | Rate | Median req→detect | IP coverage | Enforced req | FP |\n|---|---|---|---|---|---|---|---|\n")
	for _, c := range r.Classes {
		fp := ""
		if c.Class == "legit" {
			fp = fmt.Sprintf("%d/%d", c.FalsePositives, c.Sessions)
		}
		det := fmt.Sprintf("%d", c.Detected)
		rate := pct(c.DetectionRate)
		if c.Class == "legit" {
			det, rate = "–", "–"
		}
		fmt.Fprintf(&b, "| %s | %d | %s | %s | %.0f | %s | %d/%d | %s |\n", c.Class, c.Sessions, det, rate, c.MedianReqToDetect, pct(c.IPCoverage), c.Enforced, c.Requests, fp)
	}
	return b.String()
}

func htmlReport(r Report, name string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>AegisMesh Attack Lab — %s</title><style>
body{font:14px system-ui,sans-serif;margin:24px;color:#1d2330}table{border-collapse:collapse;margin:12px 0}td,th{border:1px solid #dde2ea;padding:5px 9px;text-align:left}
th{background:#f0f3f8}.ok{color:#15803d;font-weight:600}.bad{color:#b00020;font-weight:600}code{background:#f0f3f8;padding:1px 4px;border-radius:3px;font-size:12px}</style></head><body>
<h1>Attack Lab — %s</h1><p>%s · %d sự kiện có nhãn · %d sự cố</p><h2>Theo lớp đối thủ</h2><table><tr><th>Lớp</th><th>Phiên</th><th>Phát hiện</th><th>Tỷ lệ</th><th>Mục tiêu</th><th>Trung vị request→phát hiện</th><th>Phủ IP</th><th>Request bị thực thi</th><th>Chặn nhầm</th></tr>`,
		html.EscapeString(name), html.EscapeString(name), r.Generated.Format("2006-01-02 15:04:05"), r.Events, len(r.Incidents))
	for _, c := range r.Classes {
		target, cls := "", ""
		if t, ok := r.Targets[c.Class]; ok {
			target = pct(t)
			cls = "ok"
			if c.DetectionRate < t {
				cls = "bad"
			}
		}
		fp := ""
		rate := pct(c.DetectionRate)
		if c.Class == "legit" {
			rate, target = "–", "FP ≤ 0,1%"
			cls = "ok"
			if c.FalsePositives > 0 {
				cls = "bad"
			}
			fp = fmt.Sprintf("%d/%d", c.FalsePositives, c.Sessions)
		}
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td><td>%d</td><td class=%q>%s</td><td>%s</td><td>%.0f</td><td>%s</td><td>%d/%d</td><td class=%q>%s</td></tr>",
			c.Class, c.Sessions, c.Detected, cls, rate, target, c.MedianReqToDetect, pct(c.IPCoverage), c.Enforced, c.Requests, cls, fp)
	}
	b.WriteString("</table><h2>Phiên</h2><table><tr><th>Nhãn</th><th>Request</th><th>Phát hiện ở request</th><th>Giây</th><th>IP (phát hiện/tổng)</th><th>Thực thi</th><th>Dự kiến</th><th>Tín hiệu</th></tr>")
	for _, s := range r.Sessions {
		det := "–"
		if s.Detected {
			det = fmt.Sprint(s.RequestsToDetect)
		}
		var sig []string
		for _, x := range s.Signals {
			sig = append(sig, "<code>"+html.EscapeString(x)+"</code>")
		}
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%d</td><td>%s</td><td>%.1f</td><td>%d/%d</td><td>%s</td><td>%s</td><td>%s</td></tr>",
			html.EscapeString(s.Label), s.Requests, det, s.SecondsToDetect, s.IPsDetected, s.IPs, kv(s.Enforced), kv(s.Intended), strings.Join(sig, " "))
	}
	b.WriteString("</table><h2>Sự cố</h2><table><tr><th>#</th><th>Mức</th><th>Lớp</th><th>Tiêu đề</th><th>Campaign</th><th>Sự kiện</th></tr>")
	for _, i := range r.Incidents {
		fmt.Fprintf(&b, "<tr><td>%v</td><td>%v</td><td>%v</td><td>%s</td><td><code>%s</code></td><td>%v</td></tr>", i["id"], i["severity"], i["adversary_class"],
			html.EscapeString(fmt.Sprint(i["title"])), html.EscapeString(fmt.Sprint(i["campaign_key"])), i["event_count"])
	}
	b.WriteString("</table></body></html>")
	return b.String()
}

func kv(m map[string]int) string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		out = append(out, fmt.Sprintf("%s:%d", k, m[k]))
	}
	return strings.Join(out, " ")
}
