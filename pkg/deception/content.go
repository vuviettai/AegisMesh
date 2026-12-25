package deception

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"html"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Responder renders deception content. Safe by construction (§6.2): no real
// data, no executable code aimed at the client, no third-party links.
type Responder struct {
	Canary          *Canary
	LabyrinthPrefix string
	SiteName        string
	tarpit          chan struct{}
	maxTarpit       time.Duration
}

func NewResponder(c *Canary, labyrinthPrefix string, maxConcurrentTarpit int, maxTarpit time.Duration) *Responder {
	if labyrinthPrefix == "" {
		labyrinthPrefix = "/internal-archive"
	}
	if maxConcurrentTarpit <= 0 {
		maxConcurrentTarpit = 64
	}
	if maxTarpit <= 0 {
		maxTarpit = 20 * time.Second
	}
	return &Responder{Canary: c, LabyrinthPrefix: labyrinthPrefix, SiteName: "portal", tarpit: make(chan struct{}, maxConcurrentTarpit), maxTarpit: maxTarpit}
}

func seedOf(parts ...string) uint64 {
	h := fnv.New64a()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return h.Sum64()
}

// Honeytoken renders the trap identified by kind. entity is the pseudonymous
// requester (canary ids bind to it). Returns content type and body.
func (r *Responder) Honeytoken(kind, htID, entity, path string) (string, []byte) {
	id := r.Canary.IDFor(entity, htID)
	switch kind {
	case "env":
		return "text/plain; charset=utf-8", []byte(fmt.Sprintf(`APP_ENV=production
APP_DEBUG=false
APP_URL=https://%s.internal
DB_CONNECTION=pgsql
DB_HOST=10.20.4.17
DB_PORT=5432
DB_DATABASE=portal_prod
DB_USERNAME=portal_svc
DB_PASSWORD=%s
REDIS_HOST=10.20.4.21
AWS_ACCESS_KEY_ID=%s
AWS_SECRET_ACCESS_KEY=%s
AWS_DEFAULT_REGION=ap-southeast-1
JWT_SECRET=%s
PAYMENT_API_KEY=%s
# legacy export endpoint, see %s/
`, r.SiteName, r.Canary.Password(id), r.Canary.AWSKeyID(id), strings.ToLower(r.Canary.APIToken(id+1)), r.Canary.JWTSecret(id), r.Canary.APIToken(id), r.LabyrinthPrefix))
	case "config":
		return "text/plain; charset=utf-8", []byte(fmt.Sprintf(`[database]
host = 10.20.4.17
user = portal_admin
password = %s

[storage]
access_key = %s
endpoint = s3.internal

[admin]
backup_index = %s/backups/index
`, r.Canary.Password(id), r.Canary.AWSKeyID(id), r.LabyrinthPrefix))
	case "openapi":
		paths := map[string]any{}
		for i := 0; i < 6; i++ {
			p := fmt.Sprintf("%s/api/v0/%s", r.LabyrinthPrefix, word(seedOf(htID, fmt.Sprint(i))))
			paths[p] = map[string]any{"get": map[string]any{"summary": "internal export", "security": []any{map[string]any{"bearer": []any{}}}}}
		}
		doc := map[string]any{"openapi": "3.0.1", "info": map[string]any{"title": "Internal Admin API", "version": "0.9.3"},
			"servers": []any{map[string]any{"url": "/"}}, "paths": paths,
			"components": map[string]any{"securitySchemes": map[string]any{"bearer": map[string]any{"type": "http", "scheme": "bearer", "description": "service token: " + r.Canary.APIToken(id)}}}}
		b, _ := json.MarshalIndent(doc, "", "  ")
		return "application/json", b
	case "admin_api":
		return r.labyrinthJSON(path, entity, id)
	case "git":
		return "text/plain", []byte("[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://deploy:" + r.Canary.Password(id) + "@git.internal/portal/portal.git\n")
	case "backup":
		return "application/octet-stream", []byte("-- PostgreSQL database dump (truncated)\n-- see " + r.LabyrinthPrefix + "/backups/index\n")
	}
	return r.Labyrinth(path, entity)
}

var words = []string{"export", "ledger", "accounts", "archive", "billing", "citizens", "records", "reports", "payroll", "vault", "keys", "backup", "audit", "staff", "contracts", "invoices", "partners", "settlement", "registry", "tokens"}

func word(seed uint64) string { return words[seed%uint64(len(words))] }

// Labyrinth renders a deterministic page: same path → same content, with
// links deeper into the labyrinth (bundle labyrinth-v1).
func (r *Responder) Labyrinth(path, entity string) (string, []byte) {
	if strings.Contains(path, "/api/") || strings.HasSuffix(path, ".json") {
		return r.labyrinthJSON(path, entity, r.Canary.IDFor(entity, "LAB"))
	}
	seed := seedOf("lab", path)
	rng := rand.New(rand.NewPCG(seed, seed>>7))
	var b strings.Builder
	title := strings.Title(word(seed)) + " " + strings.Title(word(seed>>9))
	fmt.Fprintf(&b, "<!doctype html><html><head><meta charset=\"utf-8\"><title>%s</title></head><body>\n<h1>%s</h1>\n<p>Index generated %s. Restricted to internal staff.</p>\n<ul>\n",
		html.EscapeString(title), html.EscapeString(title), time.Unix(1_700_000_000+int64(seed%30_000_000), 0).UTC().Format("2006-01-02"))
	n := 5 + rng.IntN(6)
	base := strings.TrimSuffix(r.LabyrinthPrefix, "/")
	for i := 0; i < n; i++ {
		s := rng.Uint64()
		href := fmt.Sprintf("%s/%s/%d-%s", base, word(s), 2019+int(s%6), word(s>>11))
		if i%3 == 0 {
			href += ".json"
		}
		fmt.Fprintf(&b, "<li><a href=\"%s\">%s</a> (%d KB)</li>\n", href, html.EscapeString(word(s>>3)+"-"+word(s>>5)), 12+int(s%900))
	}
	b.WriteString("</ul>\n</body></html>\n")
	return "text/html; charset=utf-8", []byte(b.String())
}

func (r *Responder) labyrinthJSON(path, entity string, id uint32) (string, []byte) {
	seed := seedOf("labj", path)
	rng := rand.New(rand.NewPCG(seed, seed>>3))
	items := []map[string]any{}
	for i := 0; i < 8; i++ {
		s := rng.Uint64()
		items = append(items, map[string]any{
			"id":         int(s % 100000),
			"name":       "record-" + word(s) + "-" + fmt.Sprint(s%997),
			"status":     []string{"archived", "pending", "exported"}[s%3],
			"export_url": fmt.Sprintf("%s/api/v0/%s/%d", strings.TrimSuffix(r.LabyrinthPrefix, "/"), word(s>>4), s%100000),
		})
	}
	var tok [4]byte
	binary.BigEndian.PutUint32(tok[:], id)
	doc := map[string]any{"data": items, "page": 1 + int(seed%40), "next": fmt.Sprintf("%s?page=%d", path, 2+int(seed%40)),
		"service_token": r.Canary.APIToken(id)}
	b, _ := json.Marshal(doc)
	return "application/json", b
}

// RobotsHints returns Disallow lines that seed honeytokens.
func RobotsHints(paths []string) string {
	var b strings.Builder
	for _, p := range paths {
		fmt.Fprintf(&b, "Disallow: %s\n", p)
	}
	return b.String()
}

// HiddenLinkHTML is invisible to humans and not part of any UI flow.
func HiddenLinkHTML(paths []string, comments []string) string {
	var b strings.Builder
	for _, p := range comments {
		fmt.Fprintf(&b, "<!-- TODO remove before release: %s -->", html.EscapeString(p))
	}
	for _, p := range paths {
		fmt.Fprintf(&b, `<a href="%s" style="display:none" aria-hidden="true" tabindex="-1" rel="nofollow">reports</a>`, html.EscapeString(p))
	}
	return b.String()
}

// Tarpit delays the response with a node-wide concurrency ceiling (§6.2).
// It returns false if the tarpit is full (caller should fall back to deny).
func (r *Responder) Tarpit(w http.ResponseWriter, req *http.Request, delay time.Duration, body []byte, contentType string) bool {
	select {
	case r.tarpit <- struct{}{}:
	default:
		return false
	}
	defer func() { <-r.tarpit }()
	if delay > r.maxTarpit {
		delay = r.maxTarpit
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	// Drip the body over the delay window.
	chunks := 8
	if len(body) < chunks {
		chunks = 1
	}
	step := len(body) / chunks
	pause := delay / time.Duration(chunks)
	t := time.NewTimer(pause)
	defer t.Stop()
	for i := 0; i < chunks; i++ {
		select {
		case <-req.Context().Done():
			return true
		case <-t.C:
		}
		end := (i + 1) * step
		if i == chunks-1 {
			end = len(body)
		}
		w.Write(body[i*step : end])
		if fl != nil {
			fl.Flush()
		}
		t.Reset(pause)
	}
	return true
}

// TarpitInUse reports current tarpit occupancy.
func (r *Responder) TarpitInUse() int { return len(r.tarpit) }

var jitterMu sync.Mutex
var jitterRng = rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 99))

// Jitter returns a random duration in [min, max) (§8.4 timing jitter).
func Jitter(min, max time.Duration) time.Duration {
	if max <= min {
		return min
	}
	jitterMu.Lock()
	defer jitterMu.Unlock()
	return min + time.Duration(jitterRng.Int64N(int64(max-min)))
}
