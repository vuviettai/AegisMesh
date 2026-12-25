package egress

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/policy"
)

const DefaultMaxScan = 256 * 1024

var defaultActions = map[string]string{
	"EGR-SECRET": "block", "EGR-SECRET-JWT": "alert", "EGR-STACK": "mask",
	"EGR-PII-VN": "alert", "EGR-CANARY-ECHO": "alert", "EGR-VOLUME": "alert",
}

// GenericError replaces blocked/masked bodies; it reveals nothing.
var GenericError = []byte(`{"error":"internal error"}`)
var GenericErrorHTML = []byte("<!doctype html><html><head><title>Error</title></head><body><h1>Something went wrong</h1><p>Please try again later.</p></body></html>")

// Inspector is safe for concurrent use.
type Inspector struct {
	salt   string
	canary Detector
	mu     sync.Mutex
	volume map[string]*vol // session/ip key -> bytes in window
}

type vol struct {
	bytes int64
	start time.Time
}

func NewInspector(salt string, canaryRecords []string) *Inspector {
	ms := make([][]byte, 0, len(canaryRecords))
	for _, c := range canaryRecords {
		ms = append(ms, []byte(c))
	}
	return &Inspector{salt: salt, canary: Detector{ID: "EGR-CANARY-ECHO", Type: "canary_echo", Scan: canaryScan(ms)}, volume: map[string]*vol{}}
}

func TextLike(ct string) bool {
	ct = strings.ToLower(ct)
	return ct == "" || strings.HasPrefix(ct, "text/") || strings.Contains(ct, "json") || strings.Contains(ct, "xml") || strings.Contains(ct, "javascript")
}

type Result struct {
	Findings []contract.EgressFinding
	Block    bool
	Mask     bool // replace whole body with a generic error (stack traces)
	Body     []byte
}

func (in *Inspector) sampleHash(b []byte) string {
	h := sha256.Sum256(append([]byte(in.salt), b...))
	return hex.EncodeToString(h[:6])
}

// Inspect scans body (already truncated to the scan limit by the caller).
func (in *Inspector) Inspect(p policy.EgressProfile, contentType string, body []byte) Result {
	res := Result{Body: body}
	if !TextLike(contentType) || len(body) == 0 {
		return res
	}
	var redact []match
	for _, id := range p.Detectors {
		var d Detector
		switch id {
		case "EGR-CANARY-ECHO":
			d = in.canary
		case "EGR-VOLUME":
			continue
		default:
			var ok bool
			if d, ok = Builtin[id]; !ok {
				continue
			}
		}
		ms := d.Scan(body)
		if len(ms) == 0 {
			continue
		}
		action := p.Actions[id]
		if action == "" {
			action = defaultActions[id]
		}
		res.Findings = append(res.Findings, contract.EgressFinding{
			FindingType: d.Type, DetectorID: id, Count: len(ms), Action: action,
			SampleHash: in.sampleHash(body[ms[0].start:ms[0].end]),
		})
		switch action {
		case "block":
			res.Block = true
		case "mask":
			if d.Type == "pii" || d.Type == "secret" {
				redact = append(redact, ms...)
			} else {
				res.Mask = true
			}
		}
	}
	if len(redact) > 0 && !res.Block && !res.Mask {
		res.Body = maskSpans(body, redact)
	}
	return res
}

// maskSpans keeps the first 2 and last 2 characters of each span.
func maskSpans(b []byte, ms []match) []byte {
	sort.Slice(ms, func(i, j int) bool { return ms[i].start < ms[j].start })
	out := append([]byte(nil), b...)
	for _, m := range ms {
		for i := m.start + 2; i < m.end-2; i++ {
			if out[i] != '@' && out[i] != '.' {
				out[i] = '*'
			}
		}
	}
	return out
}

// Volume adds n bytes for key and reports whether the window limit is exceeded.
func (in *Inspector) Volume(key string, n int64, limit int64, window time.Duration) bool {
	if key == "" || limit <= 0 {
		return false
	}
	now := time.Now()
	in.mu.Lock()
	defer in.mu.Unlock()
	v := in.volume[key]
	if v == nil || now.Sub(v.start) > window {
		v = &vol{start: now}
		in.volume[key] = v
		if len(in.volume) > 100_000 {
			for k, x := range in.volume {
				if now.Sub(x.start) > window {
					delete(in.volume, k)
				}
			}
		}
	}
	v.bytes += n
	return v.bytes > limit
}

// ---------------------------------------------------------------------------
// BufferedWriter buffers up to Limit bytes of the response so the body can be
// inspected/transformed before anything is sent. Beyond Limit the buffered
// prefix is finalized and the rest streams through unscanned.

type Finalize func(status int, h http.Header, body []byte, truncated bool) (int, []byte)

type BufferedWriter struct {
	http.ResponseWriter
	Limit     int
	Finalize  Finalize
	status    int
	buf       bytes.Buffer
	committed bool
	passthru  bool
	Bytes     int64
	wroteHdr  bool
}

func NewBufferedWriter(w http.ResponseWriter, limit int, f Finalize) *BufferedWriter {
	if limit <= 0 {
		limit = DefaultMaxScan
	}
	return &BufferedWriter{ResponseWriter: w, Limit: limit, Finalize: f}
}

func (b *BufferedWriter) WriteHeader(code int) {
	if b.wroteHdr {
		return
	}
	b.wroteHdr = true
	b.status = code
	if code == http.StatusSwitchingProtocols || code < 200 {
		b.passthru = true
		b.ResponseWriter.WriteHeader(code)
		return
	}
	enc := b.Header().Get("Content-Encoding")
	if (enc != "" && enc != "identity") || !TextLike(b.Header().Get("Content-Type")) {
		b.passthru = true
		b.ResponseWriter.WriteHeader(code)
	}
}

func (b *BufferedWriter) Write(p []byte) (int, error) {
	if !b.wroteHdr {
		b.WriteHeader(http.StatusOK)
	}
	b.Bytes += int64(len(p))
	if b.passthru || b.committed {
		return b.ResponseWriter.Write(p)
	}
	if b.buf.Len()+len(p) <= b.Limit {
		return b.buf.Write(p)
	}
	// Overflow: finalize the prefix, then stream.
	room := b.Limit - b.buf.Len()
	b.buf.Write(p[:room])
	b.commit(true)
	if b.committed && b.passthru {
		_, err := b.ResponseWriter.Write(p[room:])
		return len(p), err
	}
	return len(p), nil
}

func (b *BufferedWriter) commit(truncated bool) {
	if b.committed {
		return
	}
	b.committed = true
	status := b.status
	if status == 0 {
		status = http.StatusOK
	}
	body := b.buf.Bytes()
	newStatus, newBody := status, body
	if b.Finalize != nil {
		newStatus, newBody = b.Finalize(status, b.Header(), body, truncated)
	}
	replaced := !bytes.Equal(newBody, body)
	if replaced || !truncated {
		b.Header().Del("Content-Length")
		if !truncated {
			b.Header().Set("Content-Length", itoa(len(newBody)))
		}
	}
	b.ResponseWriter.WriteHeader(newStatus)
	b.ResponseWriter.Write(newBody)
	// If the body was replaced (block/mask), swallow the rest of the stream.
	b.passthru = !replaced
	if replaced {
		b.ResponseWriter = discard{b.ResponseWriter}
	}
}

// Close must be called after the handler returns.
func (b *BufferedWriter) Close() {
	if b.passthru && !b.committed {
		return
	}
	b.commit(false)
}

func (b *BufferedWriter) Status() int {
	if b.status == 0 {
		return http.StatusOK
	}
	return b.status
}

func (b *BufferedWriter) Flush() {
	if b.passthru || b.committed {
		if f, ok := b.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
	}
	// While buffering, flushing is deferred (SSE etc. should not use egress profiles).
}

func (b *BufferedWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := b.ResponseWriter.(http.Hijacker); ok {
		b.passthru = true
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (b *BufferedWriter) Unwrap() http.ResponseWriter { return b.ResponseWriter }

type discard struct{ http.ResponseWriter }

func (discard) Write(p []byte) (int, error) { return len(p), nil }
func (discard) WriteHeader(int)             {}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
