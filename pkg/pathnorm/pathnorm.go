// Package pathnorm normalizes request paths, matches them against the
// declared route inventory and classifies unmatched paths (§4.4, §5.2).
package pathnorm

import (
	"path"
	"regexp"
	"strings"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/pseudo"
)

var (
	numSeg  = regexp.MustCompile(`^[0-9]+$`)
	uuidSeg = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexSeg  = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
)

// Normalize cleans the path, drops the query, and replaces numeric/uuid/hex
// segments with placeholders. It returns the normalized path and the last
// numeric segment (for ID enumeration detection).
func Normalize(raw string) (norm string, lastID string) {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if raw == "" {
		raw = "/"
	}
	trailing := strings.HasSuffix(raw, "/") && raw != "/"
	p := path.Clean("/" + raw)
	segs := strings.Split(p, "/")
	for i, s := range segs {
		switch {
		case numSeg.MatchString(s):
			lastID = s
			segs[i] = "{n}"
		case uuidSeg.MatchString(s):
			segs[i] = "{uuid}"
		case hexSeg.MatchString(s):
			segs[i] = "{hex}"
		}
	}
	norm = strings.ToLower(strings.Join(segs, "/"))
	if trailing {
		norm += "/"
	}
	return norm, lastID
}

func NormHash(norm string) string { return pseudo.Hash(norm) }

// Route is one declared route of a protected app.
type Route struct {
	ID            string   `json:"id" yaml:"id"`
	PathTemplate  string   `json:"path_template" yaml:"path_template"` // /api/users/{id}, /static/*
	Class         string   `json:"class" yaml:"class"`                 // public|api|admin|static|health|docs
	FailMode      string   `json:"fail_mode,omitempty" yaml:"fail_mode,omitempty"`
	EgressProfile string   `json:"egress_profile,omitempty" yaml:"egress_profile,omitempty"`
	Methods       []string `json:"methods,omitempty" yaml:"methods,omitempty"`
	segs          []string
	prefix        bool
}

// Matcher matches paths to routes. Exact segments beat params; longer beats shorter.
type Matcher struct {
	routes []Route
}

func NewMatcher(routes []Route) *Matcher {
	m := &Matcher{}
	for _, r := range routes {
		t := r.PathTemplate
		if strings.HasSuffix(t, "/*") {
			r.prefix = true
			t = strings.TrimSuffix(t, "/*")
		}
		r.segs = strings.Split(strings.Trim(t, "/"), "/")
		if t == "/" || t == "" {
			r.segs = nil
		}
		m.routes = append(m.routes, r)
	}
	return m
}

func (m *Matcher) Match(rawPath string) (Route, bool) {
	p := rawPath
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = path.Clean("/" + p)
	segs := strings.Split(strings.Trim(p, "/"), "/")
	if p == "/" {
		segs = nil
	}
	best, bestScore, found := Route{}, -1, false
	for _, r := range m.routes {
		if score, ok := matchSegs(r, segs); ok && score > bestScore {
			best, bestScore, found = r, score, true
		}
	}
	return best, found
}

func matchSegs(r Route, segs []string) (int, bool) {
	if r.prefix {
		if len(segs) < len(r.segs) {
			return 0, false
		}
	} else if len(segs) != len(r.segs) {
		return 0, false
	}
	score := 0
	for i, rs := range r.segs {
		if strings.HasPrefix(rs, "{") && strings.HasSuffix(rs, "}") {
			if segs[i] == "" {
				return 0, false
			}
			score += 1
			continue
		}
		if !strings.EqualFold(rs, segs[i]) {
			return 0, false
		}
		score += 3
	}
	if !r.prefix {
		score += 1
	}
	return score, true
}

// DefaultProbeList is the starting set for SIG-SENSITIVE-PROBE (§5.2).
var DefaultProbeList = []string{
	"/.env", "/.env.*", "/.git/*", "/.svn/*", "/.hg/*", "/.ds_store", "/.aws/*", "/.ssh/*",
	"/actuator", "/actuator/*", "/server-status", "/server-info", "/phpinfo.php", "/info.php",
	"/wp-admin", "/wp-admin/*", "/wp-login.php", "/xmlrpc.php", "/wp-content/*", "/wp-includes/*",
	"/phpmyadmin", "/phpmyadmin/*", "/pma/*", "/adminer.php", "/config.php", "/config.json", "/config.yml",
	"/backup*", "/*.bak", "/*.sql", "/*.zip", "/*.tar.gz", "/*.old", "/dump.sql", "/db.sql",
	"/web.config", "/.htaccess", "/.htpasswd", "/cgi-bin/*", "/console", "/jmx-console/*",
	"/vendor/phpunit/*", "/telescope/*", "/debug/*", "/_profiler/*", "/elmah.axd", "/trace.axd",
	"/solr/*", "/jenkins/*", "/manager/html", "/.vscode/*", "/.idea/*", "/docker-compose.yml",
	"/composer.json", "/package.json", "/.npmrc", "/id_rsa", "/swagger.json", "/v2/api-docs",
	"/graphql", "/api/swagger*", "/owa/*", "/remote/login", "/boaform/*", "/hnap1", "/sdk",
}

// ProbeSet matches probe patterns: exact, "prefix/*", "*.ext" (suffix), "prefix*".
type ProbeSet struct {
	exact    map[string]bool
	prefixes []string
	suffixes []string
}

func NewProbeSet(patterns []string) *ProbeSet {
	ps := &ProbeSet{exact: map[string]bool{}}
	for _, p := range patterns {
		p = strings.ToLower(p)
		switch {
		case strings.HasPrefix(p, "/*"):
			ps.suffixes = append(ps.suffixes, strings.TrimPrefix(p, "/*"))
		case strings.HasSuffix(p, "/*"):
			base := strings.TrimSuffix(p, "/*")
			ps.exact[base] = true
			ps.prefixes = append(ps.prefixes, base+"/")
		case strings.HasSuffix(p, "*"):
			ps.prefixes = append(ps.prefixes, strings.TrimSuffix(p, "*"))
		default:
			ps.exact[p] = true
		}
	}
	return ps
}

func (ps *ProbeSet) Match(rawPath string) bool {
	p := strings.ToLower(rawPath)
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = path.Clean("/" + p)
	if ps.exact[p] {
		return true
	}
	for _, pre := range ps.prefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	for _, suf := range ps.suffixes {
		if strings.HasSuffix(p, suf) {
			return true
		}
	}
	return false
}

// Classify returns the path class for a request (§4.4 path_class).
func Classify(r Route, matched bool, honeytoken bool, probe bool) string {
	switch {
	case honeytoken:
		return contract.PathClassHoneytoken
	case !matched && probe:
		return contract.PathClassSensitiveProbe
	case !matched:
		return contract.PathClassUnknown
	}
	switch r.Class {
	case "api":
		return contract.PathClassAPI
	case "static":
		return contract.PathClassStatic
	case "admin":
		return contract.PathClassAdmin
	case "health":
		return contract.PathClassHealth
	case "docs":
		return contract.PathClassDocs
	}
	return contract.PathClassPage
}
