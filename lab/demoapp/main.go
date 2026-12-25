// Command demoapp is the protected target of the Attack Lab (§16 P0): a small
// citizen-portal style app with deliberate weaknesses (IDOR, verbose SQL
// errors, a leaky debug branch) so detection and egress controls can be
// measured. All data is synthetic. Never expose it outside a lab.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

var (
	mu       sync.Mutex
	sessions = map[string]string{} // sid -> user
	tokens   = map[string]string{} // bearer -> user
)

var users = map[string]struct {
	Pass, CCCD, Phone, Name string
	ID                      int
}{
	"an":   {"an-pass-123", "001099012345", "0912345678", "Nguyen Van An (synthetic)", 1001},
	"binh": {"binh-pass-123", "079203001234", "0987654321", "Tran Thi Binh (synthetic)", 1002},
	"chi":  {"chi-pass-123", "036185000111", "0901234567", "Le Minh Chi (synthetic)", 1003},
}

func rid() string { b := make([]byte, 12); rand.Read(b); return hex.EncodeToString(b) }

func userOf(r *http.Request) string {
	mu.Lock()
	defer mu.Unlock()
	if c, err := r.Cookie("sid"); err == nil {
		if u, ok := sessions[c.Value]; ok {
			return u
		}
	}
	if a := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); a != "" {
		return tokens[a]
	}
	return ""
}

const page = `<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>%s · Cổng dịch vụ</title>
<link rel="stylesheet" href="/static/app.css"></head><body>
<nav><a href="/">Trang chủ</a> · <a href="/about">Giới thiệu</a> · <a href="/login">Đăng nhập</a></nav>
<main>%s</main><script src="/static/app.js"></script></body></html>`

func notFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-App", "demo-portal")
	w.WriteHeader(404)
	fmt.Fprint(w, `<!doctype html><html><head><title>Không tìm thấy</title></head><body><h1>404</h1><p>Không tìm thấy trang yêu cầu.</p></body></html>`)
}

func jsonOut(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func main() {
	addr := flag.String("listen", "127.0.0.1:9000", "listen")
	flag.Parse()
	m := http.NewServeMux()
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			notFound(w)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, page, "Trang chủ", `<h1>Cổng dịch vụ công (demo)</h1><p>Tra cứu hồ sơ, theo dõi thủ tục.</p><form action="/api/search"><input name="q"><button>Tìm</button></form>`)
	})
	m.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, page, "Giới thiệu", `<h1>Giới thiệu</h1><p>Ứng dụng mẫu cho phòng lab AegisMesh.</p>`)
	})
	m.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, page, "Đăng nhập", `<form method="post" action="/api/login"><input name="user"><input name="pass" type="password"><button>Đăng nhập</button></form>`)
	})
	m.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "User-agent: *\nDisallow: /admin/\n")
	})
	m.HandleFunc("/static/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/static/app.css":
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, "body{font-family:sans-serif;margin:2rem}nav a{margin-right:.5rem}")
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "// api: /api/me, /api/search?q=, /api/citizens/{id}\nfetch('/api/me').catch(()=>{});\n")
		default:
			notFound(w)
		}
	})
	m.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		jsonOut(w, 200, map[string]any{"openapi": "3.0.1", "info": map[string]string{"title": "Portal API", "version": "1.2"},
			"paths": map[string]any{"/api/login": map[string]any{"post": map[string]string{"summary": "login"}}, "/api/me": map[string]any{"get": map[string]string{"summary": "profile"}},
				"/api/search": map[string]any{"get": map[string]string{"summary": "search"}}, "/api/citizens/{id}": map[string]any{"get": map[string]string{"summary": "citizen record"}}}})
	})
	m.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			jsonOut(w, 405, map[string]string{"error": "method not allowed"})
			return
		}
		r.ParseForm()
		u, p := r.FormValue("user"), r.FormValue("pass")
		if usr, ok := users[u]; !ok || usr.Pass != p {
			jsonOut(w, 401, map[string]string{"error": "invalid credentials"})
			return
		}
		sid, tok := rid(), rid()
		mu.Lock()
		sessions[sid], tokens[tok] = u, u
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true})
		jsonOut(w, 200, map[string]string{"token": tok})
	})
	m.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		u := userOf(r)
		if u == "" {
			jsonOut(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		usr := users[u]
		jsonOut(w, 200, map[string]any{"id": usr.ID, "name": usr.Name, "cccd": usr.CCCD, "phone": usr.Phone})
	})
	m.HandleFunc("/api/citizens/", func(w http.ResponseWriter, r *http.Request) {
		if userOf(r) == "" {
			jsonOut(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		id, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/citizens/"))
		if err != nil {
			notFound(w)
			return
		}
		// Deliberate IDOR: no ownership check (A4 target).
		rec := map[string]any{"id": id, "name": fmt.Sprintf("Citizen %d (synthetic)", id), "district": "Q" + strconv.Itoa(id%12+1),
			"cccd": fmt.Sprintf("0010%02d%06d", 90+id%10, id), "phone": fmt.Sprintf("09%08d", 10000000+id)}
		if id == 4242 {
			rec["note"] = "CANARY-REC-7f3a91" // canary record seeded in the DB
		}
		jsonOut(w, 200, rec)
	})
	m.HandleFunc("/api/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		switch {
		case strings.Contains(q, "'"):
			// Deliberately verbose SQL error (EGR-STACK target).
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(500)
			fmt.Fprintf(w, "pq: syntax error at or near \"%s\"\n  at db.Query (/app/internal/db/search.go:42)\nSQLSTATE[42601]\n", q)
		case q == "__debug_dump":
			// Deliberate secret leak (EGR-SECRET target).
			jsonOut(w, 200, map[string]string{"dsn": "postgres://portal_svc:Sup3rS3cret!@10.20.4.17:5432/portal_prod"})
		default:
			jsonOut(w, 200, map[string]any{"q": q, "results": []map[string]any{{"id": 1, "title": "Thủ tục cấp đổi " + q}}})
		}
	})
	m.HandleFunc("/api/reports/", func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimPrefix(r.URL.Path, "/api/reports/") == "0" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(500)
			fmt.Fprint(w, "panic: runtime error: index out of range [0] with length 0\n\ngoroutine 17 [running]:\nmain.report(...)\n")
			return
		}
		jsonOut(w, 200, map[string]any{"report": r.URL.Path, "rows": 3})
	})
	m.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(401)
		fmt.Fprint(w, "<h1>Admin login required</h1>")
	})
	m.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	log.Printf("demoapp listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, m))
}
