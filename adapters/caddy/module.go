// Package caddy is the AegisMesh Caddy adapter (§4.1): one HTTP handler
// module that runs classify → WAF (Coraza/CRS) → decide → deceive/tarpit →
// proxy, with an egress-inspecting response writer. Decisions are made
// in-process from the signed snapshot and decision feed (ADR-002 fallback =
// primary path on Caddy); no LLM or network call sits on the request path.
//
// Build: xcaddy build --with aegismesh.local/aegismesh/adapters/caddy=./adapters/caddy ...
package caddy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
	"go.uber.org/zap/exp/zapslog"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/deception"
	"aegismesh.local/aegismesh/pkg/egress"
	"aegismesh.local/aegismesh/pkg/engine"
	"aegismesh.local/aegismesh/pkg/eventsink"
	"aegismesh.local/aegismesh/pkg/snapshotsync"
	"aegismesh.local/aegismesh/pkg/waf"
)

const Version = "0.1.0"

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("aegismesh", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("aegismesh", httpcaddyfile.Before, "reverse_proxy")
}

// Handler implements caddyhttp.MiddlewareHandler.
type Handler struct {
	ControlPlane string   `json:"control_plane,omitempty"`
	GatewayID    string   `json:"gateway_id,omitempty"`
	AppID        string   `json:"app_id,omitempty"`
	Token        string   `json:"token,omitempty"`
	PublicKeys   []string `json:"public_keys,omitempty"`
	CacheFile    string   `json:"cache_file,omitempty"`
	WAF          bool     `json:"waf,omitempty"`
	WAFParanoia  int      `json:"waf_paranoia,omitempty"`
	BodyLimit    int      `json:"body_limit,omitempty"`
	LabMode      bool     `json:"lab_mode,omitempty"`
	// FailMode applies while no valid snapshot is loaded: open | closed.
	FailMode string `json:"fail_mode,omitempty"`

	eng    *engine.Engine
	sink   *eventsink.Sink
	waf    *waf.WAF
	cancel context.CancelFunc
	log    *zap.Logger
}

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.aegismesh", New: func() caddy.Module { return new(Handler) }}
}

func (h *Handler) Provision(ctx caddy.Context) error {
	h.log = ctx.Logger()
	if h.GatewayID == "" || h.AppID == "" || h.ControlPlane == "" || len(h.PublicKeys) == 0 {
		return fmt.Errorf("aegismesh: control_plane, gateway_id, app_id and public_key are required")
	}
	if h.BodyLimit <= 0 {
		h.BodyLimit = 64 * 1024
	}
	h.eng = engine.New(engine.Options{GatewayID: h.GatewayID, LabMode: h.LabMode})
	if h.WAF {
		w, err := waf.New(h.WAFParanoia, h.BodyLimit, "")
		if err != nil {
			return fmt.Errorf("aegismesh: waf: %w", err)
		}
		h.waf = w
	}
	sc, err := snapshotsync.New(snapshotsync.Config{
		ControlPlane: h.ControlPlane, GatewayID: h.GatewayID, AdapterType: "caddy", Version: Version,
		Token: h.Token, PublicKeys: h.PublicKeys, CacheFile: h.CacheFile,
		Log: slogFrom(h.log),
	}, h.eng)
	if err != nil {
		return err
	}
	h.sink = eventsink.New(h.ControlPlane, h.Token, 10_000, 200, time.Second)
	bg, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	// First poll synchronously (short timeout) so a fresh gateway starts with policy.
	pctx, pc := context.WithTimeout(bg, 3*time.Second)
	if err := sc.LoadCache(); err != nil {
		_ = err
	}
	if err := sc.PollOnce(pctx); err != nil {
		h.log.Warn("aegismesh: initial snapshot fetch failed", zap.Error(err))
	}
	pc()
	go sc.Run(bg)
	go h.sink.Run(bg)
	return nil
}

func (h *Handler) Cleanup() error {
	if h.cancel != nil {
		h.cancel()
	}
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if !h.eng.Ready() {
		if h.FailMode == "closed" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return nil
		}
		return next.ServeHTTP(w, r)
	}

	// Read a bounded body prefix for WAF + canary scanning, then restore the body.
	var bodyPrefix []byte
	if r.Body != nil && r.ContentLength != 0 && (r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH") {
		buf, _ := io.ReadAll(io.LimitReader(r.Body, int64(h.BodyLimit)))
		bodyPrefix = buf
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(buf), r.Body), r.Body}
	}

	p := h.eng.Prepare(engine.Input{
		AppID: h.AppID, Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, Proto: r.Proto,
		Header: r.Header, RemoteAddr: r.RemoteAddr, TLSFP: tlsFP(r), BodySize: r.ContentLength, BodyPrefix: bodyPrefix,
	})
	if h.waf != nil && p.Honeytoken == nil && !p.Labyrinth {
		res := h.waf.Inspect(r.Method, r.URL.RequestURI(), r.Proto, r.Header, r.Host, r.RemoteAddr, bodyPrefix)
		h.eng.AddWAF(p, res.RuleIDs, res.AnomalyScore, false)
	}
	d := h.eng.Decide(p)
	r.Header.Del("X-Aegis-Lab-Label")
	r.Header.Del("X-Aegis-Agent-Key")

	// Honeytokens and labyrinth pages exist only as traps: always served by
	// the deception responder (unless an enforced DENY applies).
	if (p.Honeytoken != nil || p.Labyrinth) && d.Decision != contract.Deny {
		rec := &statusRecorder{ResponseWriter: w}
		time.Sleep(deception.Jitter(10*time.Millisecond, 120*time.Millisecond))
		h.eng.ServeDeception(rec, r, p)
		h.emit(p, d, rec.status, rec.bytes, 0, nil)
		return nil
	}

	rec := &statusRecorder{ResponseWriter: w}
	if h.eng.Respond(rec, r, p, d) {
		h.emit(p, d, rec.status, rec.bytes, 0, nil)
		return nil
	}

	robots, hidden, comments := h.eng.Seeds()
	transform := p.Egress != nil || p.Robots || p.InjectHTML || !p.Matched
	if !transform {
		start := time.Now()
		err := next.ServeHTTP(rec, r)
		h.eng.Observe(p, rec.status)
		h.emit(p, d, rec.status, rec.bytes, msSince(start), nil)
		return err
	}

	// We need the plaintext body to inspect/transform it.
	r.Header.Del("Accept-Encoding")
	limit := egress.DefaultMaxScan
	if p.Egress != nil && p.Egress.MaxScanBytes > 0 {
		limit = p.Egress.MaxScanBytes
	}
	var findings []contract.EgressFinding
	insp := h.eng.Inspector()
	bw := egress.NewBufferedWriter(rec, limit, func(status int, hdr http.Header, body []byte, truncated bool) (int, []byte) {
		ct := hdr.Get("Content-Type")
		if !p.Matched && status == http.StatusNotFound {
			h.eng.LearnNotFound(p.Req.AppID, ct, body)
		}
		if p.Robots && status == 200 {
			body = append(append([]byte{}, body...), []byte("\n"+deception.RobotsHints(robots))...)
		}
		if p.InjectHTML && status == 200 && strings.Contains(ct, "text/html") {
			if i := bytes.LastIndex(body, []byte("</body>")); i >= 0 {
				inj := []byte(deception.HiddenLinkHTML(hidden, comments))
				body = append(append(append([]byte{}, body[:i]...), inj...), body[i:]...)
			}
		}
		if p.Egress != nil && insp != nil {
			res := insp.Inspect(*p.Egress, ct, body)
			findings = res.Findings
			if res.Block || res.Mask {
				if strings.Contains(ct, "html") {
					return http.StatusInternalServerError, egress.GenericErrorHTML
				}
				return http.StatusInternalServerError, egress.GenericError
			}
			body = res.Body
		}
		return status, body
	})
	start := time.Now()
	err := next.ServeHTTP(bw, r)
	bw.Close()
	if p.Egress != nil && insp != nil && p.Egress.MaxBytesPerSession > 0 {
		key := p.Keys.Session
		if key == "" {
			key = p.Keys.IP
		}
		if insp.Volume(key, bw.Bytes, p.Egress.MaxBytesPerSession, 15*time.Minute) {
			findings = append(findings, contract.EgressFinding{FindingType: "volume", DetectorID: "EGR-VOLUME", Count: 1, Action: "alert"})
		}
	}
	h.eng.Observe(p, bw.Status())
	h.emit(p, d, rec.status, rec.bytes, msSince(start), findings)
	return err
}

func (h *Handler) emit(p *engine.Prepared, d contract.DecisionResponse, status int, bytes int64, upstreamMS float64, f []contract.EgressFinding) {
	if status == 0 {
		status = 200
	}
	h.sink.Emit(h.eng.Event(p, d, status, bytes, upstreamMS, f))
}

func msSince(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }

// tlsFP: JA4 needs the raw ClientHello, which Caddy's handler API does not
// expose (ADR-004). Until a listener wrapper is prototyped we use a coarse
// fingerprint from the negotiated parameters, which still separates many
// HTTP libraries from browsers.
func tlsFP(r *http.Request) string {
	if r.TLS == nil {
		return ""
	}
	return fmt.Sprintf("t%x-%x-%s", r.TLS.Version, r.TLS.CipherSuite, r.TLS.NegotiatedProtocol)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (s *statusRecorder) WriteHeader(c int) {
	if s.status == 0 {
		s.status = c
	}
	s.ResponseWriter.WriteHeader(c)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = 200
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Caddyfile:
//
//	aegismesh {
//	    control_plane http://127.0.0.1:8480
//	    gateway_id    gw-caddy-1
//	    app_id        demo-portal
//	    token         {env.AEGIS_GATEWAY_TOKEN}
//	    public_key    <base64>
//	    cache_file    /var/lib/aegismesh/snapshot.json
//	    waf           on
//	    waf_paranoia  1
//	    body_limit    65536
//	    fail_mode     open
//	    lab_mode
//	}
func parseCaddyfile(hd httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var h Handler
	err := h.UnmarshalCaddyfile(hd.Dispenser)
	return &h, err
}

func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for d.NextBlock(0) {
			key := d.Val()
			var val string
			if key != "lab_mode" {
				if !d.NextArg() {
					return d.ArgErr()
				}
				val = d.Val()
			}
			switch key {
			case "control_plane":
				h.ControlPlane = val
			case "gateway_id":
				h.GatewayID = val
			case "app_id":
				h.AppID = val
			case "token":
				h.Token = val
			case "public_key":
				h.PublicKeys = append(h.PublicKeys, val)
			case "cache_file":
				h.CacheFile = val
			case "waf":
				h.WAF = val == "on" || val == "true"
			case "waf_paranoia":
				fmt.Sscan(val, &h.WAFParanoia)
			case "body_limit":
				fmt.Sscan(val, &h.BodyLimit)
			case "fail_mode":
				h.FailMode = val
			case "lab_mode":
				h.LabMode = true
			default:
				return d.Errf("unknown aegismesh option %q", key)
			}
		}
	}
	return nil
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
)

func slogFrom(l *zap.Logger) *slog.Logger {
	return slog.New(zapslog.NewHandler(l.Core()))
}
