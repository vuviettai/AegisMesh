package engine

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/bits"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/deception"
)

// NotFoundProfile mimics the protected app's own 404 so DENY is
// indistinguishable from a missing route (§8.4).
type NotFoundProfile struct {
	ContentType string
	Body        []byte
	Learned     time.Time
}

var defaultNotFound = &NotFoundProfile{ContentType: "text/plain; charset=utf-8", Body: []byte("404 page not found\n")}

// LearnNotFound caches the upstream's 404 for unmatched paths.
func (e *Engine) LearnNotFound(appID, contentType string, body []byte) {
	if len(body) > 16*1024 {
		return
	}
	if v, ok := e.notFound.Load(appID); ok && time.Since(v.(*NotFoundProfile).Learned) < 10*time.Minute {
		return
	}
	e.notFound.Store(appID, &NotFoundProfile{ContentType: contentType, Body: append([]byte(nil), body...), Learned: time.Now()})
}

func (e *Engine) notFoundFor(appID string) *NotFoundProfile {
	if v, ok := e.notFound.Load(appID); ok {
		return v.(*NotFoundProfile)
	}
	return defaultNotFound
}

// Respond writes the response for a non-ALLOW decision. It returns true if
// the request was fully handled (the adapter must not proxy it).
// Nothing written here reveals AegisMesh, a rule id or a reason (§8.4).
func (e *Engine) Respond(w http.ResponseWriter, r *http.Request, p *Prepared, d contract.DecisionResponse) bool {
	switch d.Decision {
	case contract.Allow, contract.LogOnly:
		return false
	case contract.Deny:
		time.Sleep(deception.Jitter(5*time.Millisecond, 60*time.Millisecond))
		if p.Authenticated && p.Matched && len(p.CanaryIDs) == 0 {
			// Authenticated users get a reference id for false-positive appeals.
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, "<!doctype html><html><body><h1>Access temporarily restricted</h1><p>Reference: %s</p></body></html>", p.Req.RequestID[:12])
			return true
		}
		nf := e.notFoundFor(p.Req.AppID)
		w.Header().Set("Content-Type", nf.ContentType)
		w.WriteHeader(http.StatusNotFound)
		w.Write(nf.Body)
		return true
	case contract.RateLimit:
		ra := 20 + int(deception.Jitter(0, 40*time.Second)/time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(ra))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte("Too Many Requests\n"))
		return true
	case contract.Challenge:
		if e.ChallengePassed(r, p) {
			return false
		}
		diff := 16
		if d.Challenge != nil && d.Challenge.Difficulty > 0 {
			diff = d.Challenge.Difficulty
		}
		e.writeChallenge(w, p, diff)
		return true
	case contract.Tarpit:
		delay := 2 * time.Second
		if d.Tarpit != nil && d.Tarpit.DelayMS > 0 {
			delay = time.Duration(d.Tarpit.DelayMS) * time.Millisecond
		}
		delay += deception.Jitter(0, delay/4)
		ct, body := "text/html; charset=utf-8", []byte("<!doctype html><html><body><p>Loading…</p></body></html>\n")
		if !p.Matched {
			nf := e.notFoundFor(p.Req.AppID)
			ct, body = nf.ContentType, nf.Body
		} else {
			ct, body = e.Deceiver.Labyrinth(r.URL.Path, p.BindEntity())
		}
		if !e.Deceiver.Tarpit(w, r, delay, body, ct) {
			// Tarpit full: fall back to a cheap 404 rather than holding more connections.
			nf := e.notFoundFor(p.Req.AppID)
			w.Header().Set("Content-Type", nf.ContentType)
			w.WriteHeader(http.StatusNotFound)
			w.Write(nf.Body)
		}
		return true
	case contract.Deceive:
		time.Sleep(deception.Jitter(20*time.Millisecond, 250*time.Millisecond))
		e.ServeDeception(w, r, p)
		return true
	}
	return false
}

// ServeDeception serves honeytoken or labyrinth content.
func (e *Engine) ServeDeception(w http.ResponseWriter, r *http.Request, p *Prepared) {
	var ct string
	var body []byte
	if p.Honeytoken != nil {
		ct, body = e.Deceiver.Honeytoken(p.Honeytoken.Kind, p.Honeytoken.ID, p.BindEntity(), r.URL.Path)
	} else {
		ct, body = e.Deceiver.Labyrinth(r.URL.Path, p.BindEntity())
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	w.Write(body)
}

// ---- proof-of-work challenge (ADR-012: self-hosted, no third party) ----

const challengeCookie = "_amc"

func (e *Engine) challengeKey() []byte {
	if s := e.st.Load(); s != nil {
		return []byte("chal|" + s.snap.Body.CanarySecret)
	}
	return []byte("chal")
}

func (e *Engine) challengeDifficulty() int {
	if s := e.st.Load(); s != nil && s.snap.Body.Policy.Challenge.Difficulty > 0 {
		return min(max(s.snap.Body.Policy.Challenge.Difficulty, 8), 24)
	}
	return 16
}

func (e *Engine) challengeSeed(p *Prepared, bucket int64) string {
	m := hmac.New(sha256.New, e.challengeKey())
	fmt.Fprintf(m, "%s|%d", p.Keys.IP, bucket)
	return hex.EncodeToString(m.Sum(nil)[:12])
}

func leadingZeroBits(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0 {
			n += 8
			continue
		}
		n += bits.LeadingZeros8(x)
		break
	}
	return n
}

// ChallengePassed verifies the PoW cookie: seed.nonce.sig
func (e *Engine) ChallengePassed(r *http.Request, p *Prepared) bool {
	c, err := r.Cookie(challengeCookie)
	if err != nil {
		return false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 {
		return false
	}
	seed, nonce, sig := parts[0], parts[1], parts[2]
	bucket := time.Now().Unix() / 3600
	if seed != e.challengeSeed(p, bucket) && seed != e.challengeSeed(p, bucket-1) {
		return false
	}
	_ = sig // difficulty echo; the proof is seed binding (HMAC of ip+hour) + PoW
	h := sha256.Sum256([]byte(seed + nonce))
	return leadingZeroBits(h[:]) >= e.challengeDifficulty()
}

func (e *Engine) writeChallenge(w http.ResponseWriter, p *Prepared, diff int) {
	diff = max(diff, e.challengeDifficulty())
	seed := e.challengeSeed(p, time.Now().Unix()/3600)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusServiceUnavailable)
	fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>Checking your browser</title></head>
<body><p>Checking your browser…</p><script>
(async()=>{const s=%q,d=%d,enc=new TextEncoder();
function lz(b){let n=0;for(const x of b){if(x===0){n+=8;continue}n+=Math.clz32(x)-24;break}return n}
for(let i=0;;i++){const h=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(s+i)));
if(lz(h)>=d){document.cookie='%s='+s+'.'+i+'.'+btoa(String(d))+';path=/;max-age=3600;SameSite=Lax';location.reload();return}}})();
</script></body></html>`, seed, diff, challengeCookie)
}
