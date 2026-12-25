// Package policy defines the SecurityPolicy / AppInventory documents,
// validates and compiles them into a signed Snapshot (§2.2, §8).
package policy

import (
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/pathnorm"
	"aegismesh.local/aegismesh/pkg/pseudo"
)

type Metadata struct {
	Name  string `yaml:"name" json:"name"`
	Scope Scope  `yaml:"scope" json:"scope"`
}

type Scope struct {
	Tenant string `yaml:"tenant" json:"tenant"`
	App    string `yaml:"app" json:"app"` // "*" = all apps
}

// SecurityPolicy (kind: SecurityPolicy).
type SecurityPolicy struct {
	APIVersion string     `yaml:"apiVersion" json:"apiVersion"`
	Kind       string     `yaml:"kind" json:"kind"`
	Metadata   Metadata   `yaml:"metadata" json:"metadata"`
	Spec       PolicySpec `yaml:"spec" json:"spec"`
}

type PolicySpec struct {
	Mode             contract.Mode            `yaml:"mode" json:"mode"`
	RouteModes       map[string]contract.Mode `yaml:"route_modes,omitempty" json:"route_modes,omitempty"` // key: route id or "class:<class>"
	Rules            []Rule                   `yaml:"rules" json:"rules"`
	ResponseProfiles map[string]string        `yaml:"response_profiles,omitempty" json:"response_profiles,omitempty"`
	FailMode         map[string]string        `yaml:"fail_mode,omitempty" json:"fail_mode,omitempty"` // "default" + CEL expr keys
	SignalWeights    map[string]int           `yaml:"signal_weights,omitempty" json:"signal_weights,omitempty"`
	ProbePaths       []string                 `yaml:"probe_paths,omitempty" json:"probe_paths,omitempty"`
	Deception        DeceptionSpec            `yaml:"deception" json:"deception"`
	Egress           EgressSpec               `yaml:"egress" json:"egress"`
	Allowlist        []AllowEntry             `yaml:"allowlist,omitempty" json:"allowlist,omitempty"`
	TrustedProxies   []string                 `yaml:"trusted_proxies,omitempty" json:"trusted_proxies,omitempty"`
	Tarpit           TarpitLimits             `yaml:"tarpit,omitempty" json:"tarpit,omitempty"`
	Challenge        ChallengeConfig          `yaml:"challenge,omitempty" json:"challenge,omitempty"`
}

type Rule struct {
	ID          string `yaml:"id" json:"id"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	When        string `yaml:"when" json:"when"`
	Action      Action `yaml:"action" json:"action"`
	Tier        string `yaml:"tier" json:"tier"` // T0 | T1
	// AllowHealth must be set explicitly for a rule that may DENY health routes.
	AllowHealth bool `yaml:"allow_health,omitempty" json:"allow_health,omitempty"`
}

type Action struct {
	Decision      contract.Decision `yaml:"decision" json:"decision"`
	TTL           int               `yaml:"ttl,omitempty" json:"ttl,omitempty"`
	Bundle        string            `yaml:"bundle,omitempty" json:"bundle,omitempty"`
	DelayMS       int               `yaml:"delay_ms,omitempty" json:"delay_ms,omitempty"`
	Requests      int               `yaml:"requests,omitempty" json:"requests,omitempty"`
	WindowSeconds int               `yaml:"window_seconds,omitempty" json:"window_seconds,omitempty"`
	Challenge     string            `yaml:"challenge,omitempty" json:"challenge,omitempty"`
	Difficulty    int               `yaml:"difficulty,omitempty" json:"difficulty,omitempty"`
	Profile       string            `yaml:"profile,omitempty" json:"profile,omitempty"`
}

type Honeytoken struct {
	ID       string   `yaml:"id" json:"id"`
	Path     string   `yaml:"path" json:"path"`
	Kind     string   `yaml:"kind" json:"kind"`                               // env | config | openapi | admin_api | git | backup
	SeededIn []string `yaml:"seeded_in,omitempty" json:"seeded_in,omitempty"` // robots | html_comment | hidden_link | openapi
}

type DeceptionSpec struct {
	Enabled         bool         `yaml:"enabled" json:"enabled"`
	Honeytokens     []Honeytoken `yaml:"honeytokens,omitempty" json:"honeytokens,omitempty"`
	HiddenLinks     bool         `yaml:"hidden_links,omitempty" json:"hidden_links,omitempty"`
	HiddenLinkPaths []string     `yaml:"hidden_link_paths,omitempty" json:"hidden_link_paths,omitempty"`
	RobotsHints     bool         `yaml:"robots_hints,omitempty" json:"robots_hints,omitempty"`
	Bundles         []string     `yaml:"bundles,omitempty" json:"bundles,omitempty"`
	LabyrinthPrefix string       `yaml:"labyrinth_prefix,omitempty" json:"labyrinth_prefix,omitempty"`
}

type EgressProfile struct {
	Detectors          []string          `yaml:"detectors" json:"detectors"`
	Actions            map[string]string `yaml:"actions,omitempty" json:"actions,omitempty"` // detector -> mask|block|alert
	MaxScanBytes       int               `yaml:"max_scan_bytes,omitempty" json:"max_scan_bytes,omitempty"`
	MaxBytesPerSession int64             `yaml:"max_bytes_per_session,omitempty" json:"max_bytes_per_session,omitempty"`
}

type EgressSpec struct {
	Profiles      map[string]EgressProfile `yaml:"profiles,omitempty" json:"profiles,omitempty"`
	CanaryRecords []string                 `yaml:"canary_records,omitempty" json:"canary_records,omitempty"` // marker strings seeded in DB
}

type AllowEntry struct {
	Entity    string    `yaml:"entity" json:"entity"` // cidr or entity key
	ExpiresAt time.Time `yaml:"expires_at" json:"expires_at"`
	Owner     string    `yaml:"owner" json:"owner"`
	Reason    string    `yaml:"reason" json:"reason"`
}

type TarpitLimits struct {
	MaxConcurrent int `yaml:"max_concurrent,omitempty" json:"max_concurrent,omitempty"`
	MaxSeconds    int `yaml:"max_seconds,omitempty" json:"max_seconds,omitempty"`
}

type ChallengeConfig struct {
	Difficulty int `yaml:"difficulty,omitempty" json:"difficulty,omitempty"` // leading zero bits for PoW
	TTLSeconds int `yaml:"ttl_seconds,omitempty" json:"ttl_seconds,omitempty"`
}

// AppInventory (kind: AppInventory) declares a protected app and its routes.
type AppInventory struct {
	APIVersion string   `yaml:"apiVersion" json:"apiVersion"`
	Kind       string   `yaml:"kind" json:"kind"`
	Metadata   Metadata `yaml:"metadata" json:"metadata"`
	Spec       AppSpec  `yaml:"spec" json:"spec"`
}

type AppSpec struct {
	AppID       string           `yaml:"app_id" json:"app_id"`
	Hostnames   []string         `yaml:"hostnames,omitempty" json:"hostnames,omitempty"`
	TechStack   []string         `yaml:"tech_stack,omitempty" json:"tech_stack,omitempty"`
	Criticality string           `yaml:"criticality,omitempty" json:"criticality,omitempty"`
	Routes      []pathnorm.Route `yaml:"routes" json:"routes"`
}

// VerifiedAgent (§9). Verification on the data plane: api key hash in a
// header, or source CIDR (+ optional time window) for authorized scanners.
type VerifiedAgent struct {
	ID            string    `json:"id" yaml:"id"`
	Name          string    `json:"name" yaml:"name"`
	Owner         string    `json:"owner" yaml:"owner"`
	Method        string    `json:"method" yaml:"method"` // api_key | cidr | mtls | rdns
	KeyHash       string    `json:"key_hash,omitempty" yaml:"key_hash,omitempty"`
	CIDRs         []string  `json:"cidrs,omitempty" yaml:"cidrs,omitempty"`
	AllowedRoutes []string  `json:"allowed_routes,omitempty" yaml:"allowed_routes,omitempty"` // route ids or "*"
	Quota         int       `json:"quota,omitempty" yaml:"quota,omitempty"`                   // req/min
	ObserveOnly   bool      `json:"observe_only,omitempty" yaml:"observe_only,omitempty"`     // authorized scanner: log, never enforce
	ExpiresAt     time.Time `json:"expires_at" yaml:"expires_at"`
}

// SnapshotBody is everything a gateway needs to decide locally.
type SnapshotBody struct {
	Version        string             `json:"version"`
	IssuedAt       time.Time          `json:"issued_at"`
	ExpiresAt      time.Time          `json:"expires_at"`
	PolicyName     string             `json:"policy_name"`
	Policy         PolicySpec         `json:"policy"`
	Apps           map[string]AppSpec `json:"apps"`
	ProbePaths     []string           `json:"probe_paths"`
	VerifiedAgents []VerifiedAgent    `json:"verified_agents"`
	PseudoKey      pseudo.Key         `json:"pseudo_key"`
	PseudoPrevKey  *pseudo.Key        `json:"pseudo_prev_key,omitempty"`
	CanarySecret   string             `json:"canary_secret"` // HMAC secret for stateless canary verification
	Meta           map[string]string  `json:"meta,omitempty"`
}

// Snapshot is the signed envelope distributed to gateways.
type Snapshot struct {
	Body      SnapshotBody `json:"body"`
	KeyID     string       `json:"key_id"`
	Signature string       `json:"signature"`
}

var DefaultSignalWeights = map[string]int{
	"SIG-HONEY-HIT":           60,
	"SIG-CANARY-USE":          100,
	"SIG-SENSITIVE-PROBE":     15,
	"SIG-404-BURST":           20,
	"SIG-UNMATCHED-DIVERSITY": 10,
	"SIG-PARAM-FUZZ":          25,
	"SIG-ERROR-HARVEST":       15,
	"SIG-DOC-THEN-PROBE":      20,
	"SIG-HIDDEN-LINK":         40,
	"SIG-FP-MISMATCH":         15,
	"SIG-TIMING-AGENT":        10,
	"SIG-ID-ENUM":             25,
	"SIG-VOLUME-EGRESS":       20,
	"SIG-TI-MATCH":            20,
	"SIG-REPUTATION-HOSTING":  5,
	"SIG-SCANNER-UA":          30,
	"SIG-WAF-ANOMALY":         20,
}
