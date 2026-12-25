// Package fingerprint derives HTTP-level fingerprints and the UA/fingerprint
// mismatch signal (§1.2, SIG-FP-MISMATCH). TLS JA4 is optional (ADR-004):
// when an adapter cannot provide it, tls_fp stays empty and only the HTTP
// fingerprint is used.
package fingerprint

import (
	"net/http"
	"sort"
	"strings"

	"aegismesh.local/aegismesh/pkg/pseudo"
)

// HTTPFP hashes protocol + the order of header names + presence of the
// headers real browsers always send. Values are not included.
func HTTPFP(proto string, h http.Header, order []string) string {
	names := order
	if len(names) == 0 {
		// Go's http.Header loses order; fall back to a sorted set.
		for k := range h {
			names = append(names, strings.ToLower(k))
		}
		sort.Strings(names)
	}
	var b strings.Builder
	b.WriteString(proto)
	b.WriteByte('|')
	for _, n := range names {
		n = strings.ToLower(n)
		if skipFP[n] || strings.HasPrefix(n, "x-aegis") {
			continue
		}
		b.WriteString(n)
		b.WriteByte(',')
	}
	return pseudo.Hash(b.String())
}

// UAFamily coarsely classifies the declared User-Agent.
func UAFamily(ua string) string {
	l := strings.ToLower(ua)
	switch {
	case l == "":
		return "empty"
	case containsAny(l, "googlebot", "bingbot", "duckduckbot", "baiduspider", "yandexbot", "applebot", "coccocbot"):
		return "crawler"
	case containsAny(l, "nuclei", "sqlmap", "nikto", "gobuster", "ffuf", "dirbuster", "masscan", "zgrab", "wpscan", "nmap", "feroxbuster", "dirsearch", "httpx", "acunetix", "nessus", "openvas"):
		return "scanner"
	case containsAny(l, "curl/", "wget/", "python-requests", "python-urllib", "aiohttp", "httpx/", "go-http-client", "okhttp", "java/", "apache-httpclient", "node-fetch", "axios/", "libwww-perl", "ruby", "postmanruntime", "insomnia"):
		return "library"
	case containsAny(l, "headlesschrome", "phantomjs", "playwright", "puppeteer", "selenium"):
		return "headless"
	case containsAny(l, "mozilla/5.0") && containsAny(l, "chrome/", "firefox/", "safari/", "edg/"):
		return "browser"
	}
	return "other"
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

// Mismatch reports SIG-FP-MISMATCH: the UA claims a browser but the request
// lacks the header set every mainstream browser sends on navigation/fetch.
func Mismatch(uaFamily string, h http.Header) bool {
	if uaFamily != "browser" {
		return false
	}
	missing := 0
	if h.Get("Accept-Language") == "" {
		missing++
	}
	if h.Get("Accept-Encoding") == "" {
		missing++
	}
	if h.Get("Accept") == "" {
		missing++
	}
	// Chromium-based browsers send client hints / fetch metadata on HTTPS.
	if strings.Contains(strings.ToLower(h.Get("User-Agent")), "chrome/") && h.Get("Sec-Fetch-Mode") == "" {
		missing++
	}
	return missing >= 2
}

// Headers excluded from the HTTP fingerprint: secrets, payload-dependent
// headers, and headers added by proxies/load balancers in front of us.
var skipFP = map[string]bool{
	"cookie": true, "authorization": true, "host": true, "content-type": true, "content-length": true,
	"x-forwarded-for": true, "x-forwarded-proto": true, "x-forwarded-host": true, "x-forwarded-port": true,
	"x-real-ip": true, "forwarded": true, "via": true, "x-request-id": true, "x-envoy-external-address": true,
	"x-envoy-expected-rq-timeout-ms": true, "x-envoy-internal": true, "traceparent": true, "tracestate": true,
	"x-original-uri": true, "x-original-method": true, "x-original-host": true, "x-original-proto": true,
	"if-none-match": true, "if-modified-since": true, "cache-control": true, "pragma": true, "origin": true, "referer": true,
}
