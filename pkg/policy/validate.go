package policy

import (
	"fmt"
	"net"
	"strings"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/pathnorm"
)

const (
	MaxT1TTL         = 24 * 3600
	MaxAllowlistLife = 90 * 24 * time.Hour
)

// Validate enforces the control-plane invariants (§8.1, §8.2, §18). It is
// the Go equivalent of the Rego guard-rails planned in ADR-003.
func Validate(p SecurityPolicy, apps []AppSpec, now time.Time) []string {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if p.APIVersion != "aegismesh/v1" || p.Kind != "SecurityPolicy" {
		add("apiVersion/kind must be aegismesh/v1 SecurityPolicy")
	}
	if p.Metadata.Name == "" {
		add("metadata.name required")
	}
	spec := p.Spec
	switch spec.Mode {
	case contract.ModeObserve, contract.ModeShadow, contract.ModeEnforce:
	default:
		add("spec.mode must be observe|shadow|enforce")
	}
	for k, m := range spec.RouteModes {
		if m != contract.ModeObserve && m != contract.ModeShadow && m != contract.ModeEnforce {
			add("route_modes[%s]: invalid mode %q", k, m)
		}
	}
	bundles := map[string]bool{}
	for _, b := range spec.Deception.Bundles {
		bundles[b] = true
	}
	seen := map[string]bool{}
	for _, r := range spec.Rules {
		if r.ID == "" {
			add("rule without id")
			continue
		}
		if seen[r.ID] {
			add("duplicate rule id %s", r.ID)
		}
		seen[r.ID] = true
		d := r.Action.Decision
		if !d.Valid() {
			add("rule %s: invalid decision %q", r.ID, d)
		}
		switch r.Tier {
		case "T0":
			if d != contract.Allow && d != contract.LogOnly {
				add("rule %s: tier T0 may only ALLOW/LOG_ONLY", r.ID)
			}
		case "T1":
		case "T2", "T3":
			add("rule %s: %s actions cannot be automatic rules (need human approval)", r.ID, r.Tier)
		default:
			add("rule %s: tier must be T0|T1", r.ID)
		}
		switch d {
		case contract.Deny, contract.Tarpit, contract.Deceive:
			if r.Action.TTL <= 0 {
				add("rule %s: %s requires ttl", r.ID, d)
			}
		}
		if r.Action.TTL > MaxT1TTL {
			add("rule %s: ttl %ds exceeds T1 limit %ds", r.ID, r.Action.TTL, MaxT1TTL)
		}
		if d == contract.Deceive && r.Action.Bundle != "" && !bundles[r.Action.Bundle] {
			add("rule %s: unknown deception bundle %q", r.ID, r.Action.Bundle)
		}
		if d == contract.RateLimit && (r.Action.Requests <= 0 || r.Action.WindowSeconds <= 0) {
			add("rule %s: RATE_LIMIT requires requests and window_seconds", r.ID)
		}
		if d == contract.Tarpit && (r.Action.DelayMS <= 0 || r.Action.DelayMS > 30000) {
			add("rule %s: TARPIT delay_ms must be 1..30000", r.ID)
		}
	}
	for k, v := range spec.FailMode {
		if v != "open" && v != "closed" {
			add("fail_mode[%s] must be open|closed", k)
		}
	}
	for _, a := range spec.Allowlist {
		if a.Owner == "" || a.Reason == "" {
			add("allowlist %s: owner and reason required", a.Entity)
		}
		if a.ExpiresAt.IsZero() {
			add("allowlist %s: expires_at required (no indefinite allowlist)", a.Entity)
		} else if a.ExpiresAt.Sub(now) > MaxAllowlistLife {
			add("allowlist %s: expiry beyond %v", a.Entity, MaxAllowlistLife)
		}
	}
	for _, c := range spec.TrustedProxies {
		if _, _, err := net.ParseCIDR(c); err != nil {
			add("trusted_proxies: %q is not a CIDR", c)
		}
	}
	for name, ep := range spec.Egress.Profiles {
		for det, act := range ep.Actions {
			if act != "mask" && act != "block" && act != "alert" {
				add("egress profile %s: %s action must be mask|block|alert", name, det)
			}
		}
	}

	// Honeytoken paths must not collide with real routes (§18).
	for _, app := range apps {
		m := pathnorm.NewMatcher(app.Routes)
		for _, h := range spec.Deception.Honeytokens {
			if r, ok := m.Match(h.Path); ok && !strings.HasSuffix(r.PathTemplate, "/*") {
				add("honeytoken %s (%s) collides with route %s of app %s", h.ID, h.Path, r.ID, app.AppID)
			}
		}
		for _, r := range app.Routes {
			if r.ID == "" || r.PathTemplate == "" {
				add("app %s: route needs id and path_template", app.AppID)
			}
		}
	}

	// Compile CEL.
	comp, err := Compile(spec)
	if err != nil {
		add("compile: %v", err)
		return errs
	}

	// Health routes must never be DENIED by an automatic rule (unless explicit).
	for _, r := range comp.Rules {
		if r.Action.Decision != contract.Deny || r.AllowHealth {
			continue
		}
		act := extremeActivation("health")
		if ok, _ := evalBool(r.prg, act); ok {
			add("rule %s can DENY health-check routes; restrict it (route.class != 'health') or set allow_health", r.ID)
		}
	}

	return errs
}

// extremeActivation simulates a worst-case request on a route class.
func extremeActivation(class string) Activation {
	a := BaseActivation()
	sigs := make([]string, 0, len(DefaultSignalWeights))
	for k := range DefaultSignalWeights {
		sigs = append(sigs, k)
	}
	a["signals"] = sigs
	a["risk"] = map[string]int64{"ip": 100, "subnet": 100, "fp_combo": 100, "session": 100, "subject": 100, "api_key": 100, "max": 100}
	a["route"] = map[string]any{"id": "health", "class": class, "matched": true}
	a["request"] = map[string]any{"method": "GET", "path_class": class, "http_version": "HTTP/1.1", "body_size": int64(0)}
	a["waf"] = map[string]any{"anomaly_score": int64(100), "rule_ids": []string{"942100"}, "interrupted": true}
	return a
}
