package policy

import (
	"fmt"
	"sort"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"

	"aegismesh.local/aegismesh/pkg/contract"
)

// CEL activation layout (§8.2). Every map key listed here is always present
// at evaluation time so expressions never fail on a missing key.
//
//	signals  list<string>         local + feed signals for the request's entities
//	risk     map<string,int>      ip, subnet, fp_combo, session, subject, api_key, max
//	client   map<string,dyn>      verified_agent(bool), ua_family, asn(int), geo, hosting(bool)
//	route    map<string,dyn>      id, class, matched(bool)
//	request  map<string,dyn>      method, path_class, http_version, body_size(int)
//	waf      map<string,dyn>      anomaly_score(int), rule_ids(list), interrupted(bool)
//	identity map<string,dyn>      authenticated(bool), has_session(bool)
var celEnv = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Variable("signals", cel.ListType(cel.StringType)),
		cel.Variable("risk", cel.MapType(cel.StringType, cel.IntType)),
		cel.Variable("client", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("route", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("request", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("waf", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("identity", cel.MapType(cel.StringType, cel.DynType)),
	)
})

const celCostLimit = 10_000

type CompiledRule struct {
	Rule
	prg cel.Program
}

type CompiledFailMode struct {
	Expr string
	Mode string
	prg  cel.Program
}

// Compiled is a ready-to-evaluate policy.
type Compiled struct {
	Spec      PolicySpec
	Rules     []CompiledRule
	FailModes []CompiledFailMode
	Default   string
	Weights   map[string]int
}

func compileExpr(env *cel.Env, expr string) (cel.Program, error) {
	ast, iss := env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, iss.Err()
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("expression must return bool, got %s", ast.OutputType())
	}
	return env.Program(ast, cel.CostLimit(celCostLimit), cel.EvalOptions(cel.OptOptimize))
}

// Compile checks and compiles all CEL expressions of the policy.
func Compile(spec PolicySpec) (*Compiled, error) {
	env, err := celEnv()
	if err != nil {
		return nil, err
	}
	c := &Compiled{Spec: spec, Default: "open", Weights: map[string]int{}}
	for k, v := range DefaultSignalWeights {
		c.Weights[k] = v
	}
	for k, v := range spec.SignalWeights {
		c.Weights[k] = v
	}
	var errs []string
	for _, r := range spec.Rules {
		prg, err := compileExpr(env, r.When)
		if err != nil {
			errs = append(errs, fmt.Sprintf("rule %s: %v", r.ID, err))
			continue
		}
		c.Rules = append(c.Rules, CompiledRule{Rule: r, prg: prg})
	}
	keys := make([]string, 0, len(spec.FailMode))
	for k := range spec.FailMode {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic order
	for _, k := range keys {
		v := spec.FailMode[k]
		if k == "default" {
			c.Default = v
			continue
		}
		prg, err := compileExpr(env, k)
		if err != nil {
			errs = append(errs, fmt.Sprintf("fail_mode %q: %v", k, err))
			continue
		}
		c.FailModes = append(c.FailModes, CompiledFailMode{Expr: k, Mode: v, prg: prg})
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return c, nil
}

// Activation is the CEL input for one request.
type Activation map[string]any

func evalBool(prg cel.Program, act Activation) (bool, error) {
	out, _, err := prg.Eval(map[string]any(act))
	if err != nil {
		return false, err
	}
	b, ok := out.Value().(bool)
	return ok && b, nil
}

// Match is a rule that matched.
type Match struct {
	Rule CompiledRule
}

// Evaluate returns all matching rules, strictest decision first.
func (c *Compiled) Evaluate(act Activation) ([]Match, []error) {
	var ms []Match
	var errs []error
	for _, r := range c.Rules {
		ok, err := evalBool(r.prg, act)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.ID, err))
			continue
		}
		if ok {
			ms = append(ms, Match{Rule: r})
		}
	}
	sort.SliceStable(ms, func(i, j int) bool {
		return ms[i].Rule.Action.Decision.Severity() > ms[j].Rule.Action.Decision.Severity()
	})
	return ms, errs
}

// FailModeFor returns "open" or "closed" for the request context.
func (c *Compiled) FailModeFor(act Activation) string {
	for _, f := range c.FailModes {
		if ok, _ := evalBool(f.prg, act); ok {
			return f.Mode
		}
	}
	return c.Default
}

// ModeFor resolves the enforcement mode for a route (route id beats class beats policy default).
func (c *Compiled) ModeFor(routeID, routeClass string) contract.Mode {
	if m, ok := c.Spec.RouteModes[routeID]; ok && routeID != "" {
		return m
	}
	if m, ok := c.Spec.RouteModes["class:"+routeClass]; ok && routeClass != "" {
		return m
	}
	if c.Spec.Mode == "" {
		return contract.ModeObserve
	}
	return c.Spec.Mode
}

// BaseActivation returns an activation with every documented key present.
func BaseActivation() Activation {
	return Activation{
		"signals":  []string{},
		"risk":     map[string]int64{"ip": 0, "subnet": 0, "fp_combo": 0, "session": 0, "subject": 0, "api_key": 0, "max": 0},
		"client":   map[string]any{"verified_agent": false, "ua_family": "", "asn": int64(0), "geo": "", "hosting": false},
		"route":    map[string]any{"id": "", "class": "", "matched": false},
		"request":  map[string]any{"method": "GET", "path_class": "", "http_version": "", "body_size": int64(0)},
		"waf":      map[string]any{"anomaly_score": int64(0), "rule_ids": []string{}, "interrupted": false},
		"identity": map[string]any{"authenticated": false, "has_session": false},
	}
}
