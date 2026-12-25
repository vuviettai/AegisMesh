// Package contract holds the v1.1 wire contract shared by adapters, the
// decision service and the control plane (architecture §4.4).
//
// JSON field names are the canonical names; the JSON Schemas under
// contracts/events and the protobuf under contracts/protobuf mirror them.
package contract

import "time"

const SchemaVersion = "v1.1"

// Decision values (§4.4).
type Decision string

const (
	Allow     Decision = "ALLOW"
	Deny      Decision = "DENY"
	RateLimit Decision = "RATE_LIMIT"
	Challenge Decision = "CHALLENGE"
	LogOnly   Decision = "LOG_ONLY"
	Tarpit    Decision = "TARPIT"
	Deceive   Decision = "DECEIVE"
)

// Severity orders decisions so the strictest one wins when several rules match.
func (d Decision) Severity() int {
	switch d {
	case Allow:
		return 0
	case LogOnly:
		return 1
	case RateLimit:
		return 2
	case Challenge:
		return 3
	case Tarpit:
		return 4
	case Deceive:
		return 5
	case Deny:
		return 6
	}
	return -1
}

func (d Decision) Valid() bool { return d.Severity() >= 0 }

// Enforcement modes (§0, observe → shadow → enforce).
type Mode string

const (
	ModeObserve Mode = "observe"
	ModeShadow  Mode = "shadow"
	ModeEnforce Mode = "enforce"
)

// Path classes.
const (
	PathClassAPI            = "api"
	PathClassStatic         = "static"
	PathClassPage           = "page"
	PathClassAdmin          = "admin"
	PathClassHealth         = "health"
	PathClassDocs           = "docs" // openapi, js bundles: feeds SIG-DOC-THEN-PROBE
	PathClassSensitiveProbe = "sensitive_probe"
	PathClassHoneytoken     = "honeytoken"
	PathClassUnknown        = "unknown"
)

type Client struct {
	IP              string `json:"ip,omitempty"`        // only on the node; never leaves it
	IPPseudo        string `json:"ip_pseudo,omitempty"` // HMAC(ip) with rotating key
	SubnetPseudo    string `json:"subnet_pseudo,omitempty"`
	ASN             int    `json:"asn,omitempty"`
	Geo             string `json:"geo,omitempty"`
	UserAgentHash   string `json:"user_agent_hash,omitempty"`
	UAFamily        string `json:"ua_family,omitempty"` // browser|library|bot|empty
	TLSFP           string `json:"tls_fp,omitempty"`
	HTTPFP          string `json:"http_fp,omitempty"`
	VerifiedAgentID string `json:"verified_agent_id,omitempty"`
}

type Request struct {
	Method          string            `json:"method"`
	Path            string            `json:"-"` // raw path, node-local only
	PathTemplate    string            `json:"path_template"`
	Query           string            `json:"-"`
	ContentType     string            `json:"content_type,omitempty"`
	BodySize        int64             `json:"body_size,omitempty"`
	SelectedHeaders map[string]string `json:"selected_headers,omitempty"`
	HTTPVersion     string            `json:"http_version,omitempty"`
	ResourceID      string            `json:"resource_id,omitempty"` // numeric id extracted from template {n}, for SIG-ID-ENUM
}

type Identity struct {
	SubjectHash string `json:"subject_hash,omitempty"`
	SessionHash string `json:"session_hash,omitempty"`
	APIKeyID    string `json:"api_key_id,omitempty"`
}

type WAF struct {
	MatchedRuleIDs []string `json:"matched_rule_ids"`
	AnomalyScore   int      `json:"anomaly_score,omitempty"`
	Interrupted    bool     `json:"interrupted,omitempty"`
}

type LocalRisk struct {
	Score   int      `json:"score,omitempty"`
	Signals []string `json:"signals"`
}

type DecisionRequest struct {
	SchemaVersion string    `json:"schema_version"`
	RequestID     string    `json:"request_id"`
	GatewayID     string    `json:"gateway_id"`
	AppID         string    `json:"app_id"`
	RouteID       string    `json:"route_id"`
	RouteMatched  bool      `json:"route_matched"`
	RouteClass    string    `json:"route_class,omitempty"`
	PathNormHash  string    `json:"path_norm_hash,omitempty"`
	PathClass     string    `json:"path_class,omitempty"`
	Timestamp     time.Time `json:"timestamp"`
	Client        Client    `json:"client"`
	Request       Request   `json:"request"`
	Identity      Identity  `json:"identity"`
	WAF           WAF       `json:"waf"`
	LocalRisk     LocalRisk `json:"local_risk"`
	PolicyVersion string    `json:"policy_version"`
	FeedVersion   string    `json:"feed_version,omitempty"`
}

type RateLimitSpec struct {
	Requests      int `json:"requests"`
	WindowSeconds int `json:"window_seconds"`
}

type ChallengeSpec struct {
	Kind       string `json:"kind"` // pow | js | captcha
	Difficulty int    `json:"difficulty,omitempty"`
}

type TarpitSpec struct {
	DelayMS        int `json:"delay_ms"`
	MaxBytesPerSec int `json:"max_bytes_per_sec,omitempty"`
}

type DeceptionSpec struct {
	BundleID string `json:"bundle_id"`
}

type DecisionResponse struct {
	Decision        Decision       `json:"decision"`
	ReasonCode      string         `json:"reason_code"` // internal only, never sent to client
	PolicyVersion   string         `json:"policy_version"`
	TTLSeconds      int            `json:"ttl_seconds,omitempty"`
	RateLimit       *RateLimitSpec `json:"rate_limit,omitempty"`
	Challenge       *ChallengeSpec `json:"challenge,omitempty"`
	Tarpit          *TarpitSpec    `json:"tarpit,omitempty"`
	Deception       *DeceptionSpec `json:"deception,omitempty"`
	ResponseProfile string         `json:"response_profile,omitempty"`

	// Additive v1.1 fields used for observe/shadow rollout.
	Mode             Mode     `json:"mode,omitempty"`
	IntendedDecision Decision `json:"intended_decision,omitempty"` // what enforce mode would have done
	RuleID           string   `json:"rule_id,omitempty"`
	Signals          []string `json:"signals,omitempty"`
	RiskScore        int      `json:"risk_score,omitempty"`
	FailMode         string   `json:"fail_mode,omitempty"`
}

// EgressFinding never carries real values (§4.4).
type EgressFinding struct {
	FindingType string `json:"finding_type"` // secret|pii|stack_trace|volume|canary_echo
	DetectorID  string `json:"detector_id"`
	Count       int    `json:"count"`
	Action      string `json:"action"` // mask|block|alert
	SampleHash  string `json:"sample_hash,omitempty"`
}

type EventClient struct {
	IPPseudo        string `json:"ip_pseudo,omitempty"`
	SubnetPseudo    string `json:"subnet_pseudo,omitempty"`
	ASN             int    `json:"asn,omitempty"`
	Geo             string `json:"geo,omitempty"`
	TLSFP           string `json:"tls_fp,omitempty"`
	HTTPFP          string `json:"http_fp,omitempty"`
	FPCombo         string `json:"fp_combo,omitempty"`
	UAHash          string `json:"ua_hash,omitempty"`
	UAFamily        string `json:"ua_family,omitempty"`
	VerifiedAgentID string `json:"verified_agent_id,omitempty"`
}

// AccessEvent is emitted after the response (§4.4).
type AccessEvent struct {
	SchemaVersion     string          `json:"schema_version"`
	EventID           string          `json:"event_id"`
	RequestID         string          `json:"request_id"`
	Timestamp         time.Time       `json:"timestamp"`
	GatewayID         string          `json:"gateway_id"`
	AppID             string          `json:"app_id"`
	RouteID           string          `json:"route_id"`
	RouteMatched      bool            `json:"route_matched"`
	RouteClass        string          `json:"route_class,omitempty"`
	PathNormHash      string          `json:"path_norm_hash,omitempty"`
	PathClass         string          `json:"path_class,omitempty"`
	PathTemplate      string          `json:"path_template,omitempty"`
	ResourceID        string          `json:"resource_id,omitempty"`
	Method            string          `json:"method"`
	Status            int             `json:"status"`
	BytesOut          int64           `json:"bytes_out"`
	LatencyMS         float64         `json:"latency_ms"`
	UpstreamLatencyMS float64         `json:"upstream_latency_ms,omitempty"`
	Client            EventClient     `json:"client"`
	Identity          Identity        `json:"identity"`
	Decision          Decision        `json:"decision"`
	IntendedDecision  Decision        `json:"intended_decision,omitempty"`
	Mode              Mode            `json:"mode,omitempty"`
	ReasonCode        string          `json:"reason_code,omitempty"`
	RuleID            string          `json:"rule_id,omitempty"`
	WAFRuleIDs        []string        `json:"waf_rule_ids"`
	WAFAnomalyScore   int             `json:"waf_anomaly_score,omitempty"`
	LocalSignals      []string        `json:"local_signals,omitempty"`
	Signals           []string        `json:"signals,omitempty"`    // local + feed signals at decision time
	RiskScore         int             `json:"risk_score,omitempty"` // risk.max at decision time
	Authenticated     bool            `json:"authenticated,omitempty"`
	EgressFindings    []EgressFinding `json:"egress_findings,omitempty"`
	SamplingRate      float64         `json:"sampling_rate"`
	PolicyVersion     string          `json:"policy_version,omitempty"`

	// Lab-only ground truth label; set by the attack lab via a signed header
	// and stripped before the event leaves a non-lab gateway.
	LabLabel string `json:"lab_label,omitempty"`
}

// FeedEntry is one entity-level item on the Decision Feed (§2.2).
// Kind "decision" carries an action; kind "risk" carries a risk hint that
// the node-local engine folds into rule evaluation.
type FeedEntry struct {
	Seq        int64          `json:"seq"`
	ID         string         `json:"id"`
	Kind       string         `json:"kind"`       // decision | risk | revoke
	EntityKey  string         `json:"entity_key"` // e.g. ip:<pseudo>, fp:<combo>, session:<hash>
	Action     Decision       `json:"action,omitempty"`
	Score      int            `json:"score,omitempty"`
	Signals    []string       `json:"signals,omitempty"`
	TTLSeconds int            `json:"ttl_seconds"`
	ReasonCode string         `json:"reason_code"`
	Source     string         `json:"source"`
	Tier       string         `json:"tier"`
	IssuedAt   time.Time      `json:"issued_at"`
	ExpiresAt  time.Time      `json:"expires_at"`
	RevokesID  string         `json:"revokes_id,omitempty"`
	Tarpit     *TarpitSpec    `json:"tarpit,omitempty"`
	Deception  *DeceptionSpec `json:"deception,omitempty"`
}

// FeedBatch is the signed unit streamed to nodes.
type FeedBatch struct {
	FeedVersion string      `json:"feed_version"` // last seq as string
	Entries     []FeedEntry `json:"entries"`
	KeyID       string      `json:"key_id"`
	Signature   string      `json:"signature"` // base64 Ed25519 over canonical JSON of Entries
}
