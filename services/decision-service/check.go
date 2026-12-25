package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/engine"
)

// Action header values used to route blocked requests to /respond.
const (
	HdrAction    = "x-aegis-action"
	HdrRequestID = "x-aegis-request-id"
)

type pending struct {
	p        *engine.Prepared
	d        contract.DecisionResponse
	action   string
	method   string
	path     string
	query    string
	header   http.Header
	created  time.Time
	status   int
	bytes    int64
	upstream float64
}

type pendingStore struct {
	mu sync.Mutex
	m  map[string]*pending
}

func newPendingStore() *pendingStore { return &pendingStore{m: map[string]*pending{}} }

func (ps *pendingStore) put(id string, p *pending) {
	ps.mu.Lock()
	ps.m[id] = p
	ps.mu.Unlock()
}

func (ps *pendingStore) get(id string) *pending {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.m[id]
}

func (ps *pendingStore) take(id string) *pending {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	p := ps.m[id]
	delete(ps.m, id)
	return p
}

// reap finalizes entries whose access log never arrived (status 0 = unknown).
func (ps *pendingStore) reap(ctx context.Context, fin func(*pending)) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cut := time.Now().Add(-30 * time.Second)
		var old []*pending
		ps.mu.Lock()
		for k, p := range ps.m {
			if p.created.Before(cut) {
				old = append(old, p)
				delete(ps.m, k)
			}
		}
		ps.mu.Unlock()
		for _, p := range old {
			fin(p)
		}
	}
}

func (s *Service) finalize(p *pending) {
	if p.status > 0 {
		s.eng.Observe(p.p, p.status)
	}
	s.sink.Emit(s.eng.Event(p.p, p.d, p.status, p.bytes, p.upstream, nil))
}

// check is the shared decision path for Envoy and Nginx. It never sleeps.
func (s *Service) check(app, method, path, query, proto, host, remote string, h http.Header, body []byte) (*pending, string) {
	p := s.eng.Prepare(engine.Input{AppID: app, Method: method, Path: path, RawQuery: query, Proto: proto, Header: h,
		RemoteAddr: remote, BodySize: int64(len(body)), BodyPrefix: body})
	if s.waf != nil && p.Honeytoken == nil && !p.Labyrinth {
		uri := path
		if query != "" {
			uri += "?" + query
		}
		res := s.waf.Inspect(method, uri, proto, h, host, remote, body)
		s.eng.AddWAF(p, res.RuleIDs, res.AnomalyScore, false)
	}
	d := s.eng.Decide(p)
	action := ""
	switch {
	case (p.Honeytoken != nil || p.Labyrinth) && d.Decision != contract.Deny:
		action = "deceive"
	case d.Decision == contract.Deny:
		action = "deny"
	case d.Decision == contract.Deceive:
		action = "deceive"
	case d.Decision == contract.Tarpit:
		action = "tarpit"
	case d.Decision == contract.RateLimit:
		action = "ratelimit"
	case d.Decision == contract.Challenge:
		// A solved PoW cookie lets the request through.
		r := &http.Request{Header: h}
		if s.eng.ChallengePassed(r, p) {
			d.Decision = contract.Allow
			d.ReasonCode += "|CHALLENGE_PASSED"
		} else {
			action = "challenge"
		}
	}
	pd := &pending{p: p, d: d, action: action, method: method, path: path, query: query, header: h.Clone(), created: time.Now()}
	s.pending.put(p.Req.RequestID, pd)
	return pd, p.Req.RequestID
}

// respond serves blocked requests routed here by Envoy/Nginx.
func (s *Service) respond(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get(HdrRequestID)
	pd := s.pending.get(id)
	if pd == nil || pd.action == "" {
		// Unknown/forged id: behave like a missing page.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("404 page not found\n"))
		return
	}
	orig := r.Clone(r.Context())
	orig.Method = pd.method
	orig.URL.Path = pd.path
	orig.URL.RawQuery = pd.query
	orig.Header = pd.header
	rec := &statusWriter{ResponseWriter: w}
	switch pd.action {
	case "deceive":
		if pd.p.Honeytoken != nil || pd.p.Labyrinth {
			s.eng.ServeDeception(rec, orig, pd.p)
		} else {
			s.eng.Respond(rec, orig, pd.p, pd.d)
		}
	default:
		s.eng.Respond(rec, orig, pd.p, pd.d)
	}
	pd.status, pd.bytes = rec.code(), rec.n
}

type statusWriter struct {
	http.ResponseWriter
	status int
	n      int64
}

func (s *statusWriter) WriteHeader(c int) {
	if s.status == 0 {
		s.status = c
	}
	s.ResponseWriter.WriteHeader(c)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = 200
	}
	n, err := s.ResponseWriter.Write(b)
	s.n += int64(n)
	return n, err
}

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusWriter) code() int {
	if s.status == 0 {
		return 200
	}
	return s.status
}

// accessLog joins a post-response log line with its pending decision.
func (s *Service) accessLog(id string, status int, bytes int64, upstreamMS float64) {
	if id == "" {
		return
	}
	pd := s.pending.take(id)
	if pd == nil {
		return
	}
	if pd.status == 0 || pd.action == "" {
		pd.status, pd.bytes = status, bytes
	}
	pd.upstream = upstreamMS
	s.finalize(pd)
}

// syslogLoop receives nginx JSON access logs:
//
//	log_format aegis escape=json '{"rid":"$aegis_rid","status":$status,"bytes":$body_bytes_sent,"upstream":"$upstream_response_time"}';
//	access_log syslog:server=127.0.0.1:5140,tag=aegis aegis;
func (s *Service) syslogLoop(ctx context.Context, addr string) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		s.log.Error("syslog listen", "err", err)
		return
	}
	go func() { <-ctx.Done(); pc.Close() }()
	buf := make([]byte, 64*1024)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		line := string(buf[:n])
		i := strings.IndexByte(line, '{')
		if i < 0 {
			continue
		}
		var l struct {
			RID      string `json:"rid"`
			Status   int    `json:"status"`
			Bytes    int64  `json:"bytes"`
			Upstream string `json:"upstream"`
		}
		if json.Unmarshal([]byte(line[i:]), &l) != nil {
			continue
		}
		var up float64
		if f, err := parseFloat(strings.Split(l.Upstream, ",")[0]); err == nil {
			up = f * 1000
		}
		s.accessLog(l.RID, l.Status, l.Bytes, up)
	}
}
