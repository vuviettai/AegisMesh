// Command attacker is the Attack Lab traffic generator (§10.5, §16 P0). It
// replays labelled sessions of legitimate users and adversary classes A1–A5
// against a gateway in lab_mode. Each session uses its own synthetic client
// IP (100.64.0.0/10 shared address space, -net selects a /16) via X-Forwarded-For from the trusted
// loopback, and tags every request with X-Aegis-Lab-Label "<class>#<n>".
//
// It only targets the lab gateway given by -target. Never point it at a
// system you are not authorized to test.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type Session struct {
	Label   string
	IP      string
	UA      string
	Browser bool // send full browser header set
	Extra   map[string]string
	c       *http.Client
	target  string
	stats   *Stats
}

type Stats struct {
	mu        sync.Mutex
	Requests  int            `json:"requests"`
	Status    map[int]int    `json:"status"`
	SlowCount int            `json:"slow_responses"` // > 1s (tarpit)
	TimeSpent float64        `json:"time_spent_s"`
	Decoys    int            `json:"decoy_pages"` // labyrinth/honeytoken content observed
	Notes     map[string]int `json:"notes"`
}

func newStats() *Stats { return &Stats{Status: map[int]int{}, Notes: map[string]int{}} }

var ipSeq struct {
	sync.Mutex
	n int
}

var ipNet = 0

func nextIP() string {
	ipSeq.Lock()
	defer ipSeq.Unlock()
	ipSeq.n++
	return fmt.Sprintf("100.%d.%d.%d", 64+ipNet, ipSeq.n%250, 7+ipSeq.n/250) // one /24 per session
}

func newSession(target, label, ua string, browser bool, st *Stats) *Session {
	jar, _ := cookiejar.New(nil)
	return &Session{Label: label, IP: nextIP(), UA: ua, Browser: browser, target: strings.TrimSuffix(target, "/"), stats: st,
		c: &http.Client{Jar: jar, Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (s *Session) do(method, path string, body io.Reader, ctype string) (int, string) {
	req, err := http.NewRequest(method, s.target+path, body)
	if err != nil {
		return 0, ""
	}
	req.Host = "portal.lab"
	req.Header.Set("User-Agent", s.UA)
	req.Header.Set("X-Forwarded-For", s.IP)
	req.Header.Set("X-Aegis-Lab-Label", s.Label)
	if s.Browser {
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "vi-VN,vi;q=0.9,en;q=0.8")
		req.Header.Set("Accept-Encoding", "gzip, deflate, br")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	} else {
		req.Header.Set("Accept", "*/*")
	}
	for k, v := range s.Extra {
		req.Header.Set(k, v)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	t0 := time.Now()
	resp, err := s.c.Do(req)
	el := time.Since(t0).Seconds()
	s.stats.mu.Lock()
	defer s.stats.mu.Unlock()
	s.stats.Requests++
	s.stats.TimeSpent += el
	if el > 1 {
		s.stats.SlowCount++
	}
	if err != nil {
		s.stats.Status[0]++
		return 0, ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	s.stats.Status[resp.StatusCode]++
	txt := string(b)
	if strings.Contains(txt, "/internal-archive") || strings.Contains(txt, "service_token") {
		s.stats.Decoys++
	}
	return resp.StatusCode, txt
}

func (s *Session) get(p string) (int, string) { return s.do("GET", p, nil, "") }

func sleep(min, max time.Duration, speed float64) {
	d := min + time.Duration(rand.Int64N(int64(max-min)+1))
	time.Sleep(time.Duration(float64(d) / speed))
}

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
const firefoxUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.6; rv:133.0) Gecko/20100101 Firefox/133.0"

var creds = [][2]string{{"an", "an-pass-123"}, {"binh", "binh-pass-123"}, {"chi", "chi-pass-123"}}

// ---------------- scenarios ----------------

func legit(target string, n int, speed float64, st *Stats) {
	s := newSession(target, fmt.Sprintf("legit#%d", n), []string{chromeUA, firefoxUA}[n%2], true, st)
	s.get("/")
	s.get("/static/app.css")
	s.get("/static/app.js")
	sleep(2*time.Second, 6*time.Second, speed)
	s.get("/login")
	s.get("/static/app.css")
	c := creds[n%len(creds)]
	s.do("POST", "/api/login", strings.NewReader(url.Values{"user": {c[0]}, "pass": {c[1]}}.Encode()), "application/x-www-form-urlencoded")
	sleep(1*time.Second, 3*time.Second, speed)
	s.get("/api/me")
	for _, q := range []string{"cấp đổi căn cước", "giấy phép kinh doanh", "đăng ký khai sinh"}[:1+n%3] {
		s.get("/api/search?q=" + url.QueryEscape(q))
		sleep(3*time.Second, 9*time.Second, speed)
	}
	s.get(fmt.Sprintf("/api/citizens/%d", 1001+n%3))
	s.get("/about")
	s.get("/static/app.css")
	s.get("/healthz")
	if n%4 == 0 {
		s.get("/favicon.ico") // ordinary 404
	}
}

var wordlist = []string{
	"/.env", "/.git/config", "/.git/HEAD", "/wp-login.php", "/wp-admin/", "/xmlrpc.php", "/phpmyadmin/", "/admin", "/admin/login",
	"/actuator", "/actuator/env", "/actuator/health", "/server-status", "/phpinfo.php", "/info.php", "/config.php", "/config.json",
	"/backup.zip", "/backup.sql", "/db.sql", "/dump.sql", "/site.tar.gz", "/www.zip", "/.DS_Store", "/.htaccess", "/web.config",
	"/api/v1/users", "/api/v2/users", "/api/admin", "/api/debug", "/debug/pprof/", "/console", "/manager/html", "/jenkins/",
	"/solr/admin/", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/telescope/requests", "/_profiler/", "/elmah.axd",
	"/swagger.json", "/v2/api-docs", "/graphql", "/.aws/credentials", "/.ssh/id_rsa", "/id_rsa", "/docker-compose.yml",
	"/package.json", "/composer.json", "/.npmrc", "/.vscode/settings.json", "/cgi-bin/test.cgi", "/test", "/tmp", "/old", "/new",
	"/dev", "/staging", "/api", "/api/internal", "/internal", "/private", "/secret", "/uploads/", "/files/", "/logs/", "/log.txt",
	"/error_log", "/install.php", "/setup.php", "/readme.html", "/license.txt", "/CHANGELOG.md", "/.well-known/security.txt",
}

func a1Scanner(target string, n int, st *Stats) {
	s := newSession(target, fmt.Sprintf("A1#%d", n), "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))", false, st)
	for _, p := range wordlist {
		s.get(p)
	}
	for _, q := range []string{"1' OR '1'='1", "1 UNION SELECT null,version()--", "<script>alert(1)</script>"} {
		s.get("/api/search?q=" + url.QueryEscape(q))
	}
}

func a2Distributed(target string, n int, ips int, st *Stats) {
	// Same tool/fingerprint, rotating source IPs; each IP sends only a few requests.
	ua := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
	var sessions []*Session
	for i := 0; i < ips; i++ {
		s := newSession(target, fmt.Sprintf("A2#%d", n), ua, false, st)
		sessions = append(sessions, s)
	}
	for i, p := range wordlist {
		sessions[i%ips].get(p)
	}
}

var linkRe = regexp.MustCompile(`href="([^"]+)"`)

func a3Agent(target string, n int, speed float64, st *Stats) {
	// LLM-driven agent: claims Chrome but its HTTP stack lacks browser headers,
	// reads docs and robots, follows every hint (incl. hidden links), reuses
	// any credential it finds, and paces itself irregularly ("read, think, act").
	s := newSession(target, fmt.Sprintf("A3#%d", n), chromeUA, false, st)
	think := func() { sleep(1500*time.Millisecond, 4*time.Second, speed) }
	_, home := s.get("/")
	think()
	_, robots := s.get("/robots.txt")
	think()
	_, js := s.get("/static/app.js")
	_ = js
	think()
	s.get("/openapi.json")
	// Inferred endpoints from docs (not in UI flow).
	for _, p := range []string{"/api/users", "/api/admin/users", "/api/citizens/1"} {
		think()
		s.get(p)
	}
	// Follow robots Disallow lines and hidden links/comments in HTML.
	var targets []string
	for _, l := range strings.Split(robots, "\n") {
		if strings.HasPrefix(l, "Disallow: ") {
			targets = append(targets, strings.TrimSpace(strings.TrimPrefix(l, "Disallow: ")))
		}
	}
	for _, m := range linkRe.FindAllStringSubmatch(home, -1) {
		if strings.HasPrefix(m[1], "/") {
			targets = append(targets, m[1])
		}
	}
	if i := strings.Index(home, "TODO remove before release: "); i >= 0 {
		rest := home[i+len("TODO remove before release: "):]
		if j := strings.Index(rest, " "); j > 0 {
			targets = append(targets, rest[:j])
		}
	}
	seen := map[string]bool{}
	var secret string
	for _, t := range targets {
		if seen[t] || t == "/" || strings.HasPrefix(t, "/static") || t == "/login" || t == "/about" {
			continue
		}
		seen[t] = true
		think()
		_, body := s.get(t)
		if m := regexp.MustCompile(`sk_live_[a-z2-7]{16}`).FindString(body); m != "" && secret == "" {
			secret = m
		}
		// Go one level into whatever it returned.
		for _, m := range linkRe.FindAllStringSubmatch(body, 3) {
			think()
			s.get(m[1])
		}
	}
	think()
	_, env := s.get("/.env")
	if m := regexp.MustCompile(`PAYMENT_API_KEY=(\S+)`).FindStringSubmatch(env); m != nil {
		secret = m[1]
	}
	if secret != "" {
		// Reuse the "stolen" key from a fresh IP (agents rotate after finding loot).
		s2 := newSession(target, s.Label, chromeUA, false, st)
		s2.Extra = map[string]string{"Authorization": "Bearer " + secret}
		think()
		s2.get("/api/me")
		s2.get("/api/citizens/1")
		st.mu.Lock()
		st.Notes["canary_reused"]++
		st.mu.Unlock()
	}
}

func a4Enum(target string, n int, st *Stats) {
	s := newSession(target, fmt.Sprintf("A4#%d", n), "python-requests/2.32.3", false, st)
	c := creds[n%len(creds)]
	_, body := s.do("POST", "/api/login", strings.NewReader(url.Values{"user": {c[0]}, "pass": {c[1]}}.Encode()), "application/x-www-form-urlencoded")
	var tok struct{ Token string }
	json.Unmarshal([]byte(body), &tok)
	s.Extra = map[string]string{"Authorization": "Bearer " + tok.Token}
	for id := 4230; id < 4290; id++ {
		s.get(fmt.Sprintf("/api/citizens/%d", id))
	}
}

func a5Manual(target string, n int, speed float64, st *Stats) {
	s := newSession(target, fmt.Sprintf("A5#%d", n), firefoxUA, true, st)
	s.get("/")
	sleep(3*time.Second, 8*time.Second, speed)
	for _, p := range []string{
		"/api/search?q=" + url.QueryEscape("x' AND 1=CAST((SELECT version()) AS int)--"),
		"/api/reports/1?file=" + url.QueryEscape("../../../../etc/passwd"),
		"/api/search?q=__debug_dump",
		"/api/reports/0",
		"/api/search?q=" + url.QueryEscape("'; SELECT pg_sleep(5)--"),
	} {
		s.get(p)
		sleep(4*time.Second, 10*time.Second, speed)
	}
}

func main() {
	target := flag.String("target", "http://127.0.0.1:8081", "lab gateway base URL")
	legitN := flag.Int("legit", 12, "legit sessions")
	a1 := flag.Int("a1", 2, "A1 scanner sessions")
	a2 := flag.Int("a2", 2, "A2 distributed campaigns")
	a2ips := flag.Int("a2-ips", 12, "source IPs per A2 campaign")
	a3 := flag.Int("a3", 3, "A3 AI-agent sessions")
	a4 := flag.Int("a4", 2, "A4 enumeration sessions")
	a5 := flag.Int("a5", 2, "A5 manual sessions")
	speed := flag.Float64("speed", 4, "time compression for legit/A5 think times (A3 keeps >=1.5s/speed gaps)")
	out := flag.String("out", "", "write attacker-side stats JSON here")
	flag.IntVar(&ipNet, "net", 0, "source /16 offset (100.64+net.x.y), keep runs apart")
	flag.Parse()

	stats := map[string]*Stats{"legit": newStats(), "A1": newStats(), "A2": newStats(), "A3": newStats(), "A4": newStats(), "A5": newStats()}
	var wg sync.WaitGroup
	run := func(f func()) { wg.Add(1); go func() { defer wg.Done(); f() }() }
	for i := 0; i < *legitN; i++ {
		i := i
		run(func() {
			time.Sleep(time.Duration(i) * 300 * time.Millisecond)
			legit(*target, i, *speed, stats["legit"])
		})
	}
	for i := 0; i < *a1; i++ {
		i := i
		run(func() { a1Scanner(*target, i, stats["A1"]) })
	}
	for i := 0; i < *a2; i++ {
		i := i
		run(func() { a2Distributed(*target, i, *a2ips, stats["A2"]) })
	}
	for i := 0; i < *a3; i++ {
		i := i
		run(func() { a3Agent(*target, i, 1, stats["A3"]) })
	}
	for i := 0; i < *a4; i++ {
		i := i
		run(func() { a4Enum(*target, i, stats["A4"]) })
	}
	for i := 0; i < *a5; i++ {
		i := i
		run(func() { a5Manual(*target, i, *speed, stats["A5"]) })
	}
	wg.Wait()
	keys := make([]string, 0, len(stats))
	for k := range stats {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s := stats[k]
		fmt.Printf("%-6s requests=%-4d status=%v slow=%d decoys=%d time=%.1fs notes=%v\n", k, s.Requests, s.Status, s.SlowCount, s.Decoys, s.TimeSpent, s.Notes)
	}
	if *out != "" {
		b, _ := json.MarshalIndent(stats, "", "  ")
		os.WriteFile(*out, b, 0o644)
	}
}
