package main

import (
	"net"
	"net/http"
	"strconv"
	"strings"
)

// nginxAuth is the auth_request endpoint. Nginx forwards the original
// request headers; the original URI/method/peer come in X-Original-* headers
// (see adapters/nginx/aegismesh.conf). Responses:
//
//	204 + X-Aegis-Request-Id                 -> allow
//	403 + X-Aegis-Action + X-Aegis-Request-Id -> error_page 403 = @aegis_respond
//
// auth_request only understands 2xx / 401 / 403, so every non-allow action
// is a 403 and the real response (decoy, tarpit, 404, 429, PoW) is produced
// by /respond.
func (s *Service) nginxAuth(w http.ResponseWriter, r *http.Request) {
	if !s.eng.Ready() {
		// Let nginx decide via auth_request failure handling (500 -> error).
		http.Error(w, "no policy", http.StatusInternalServerError)
		return
	}
	uri := r.Header.Get("X-Original-URI")
	method := r.Header.Get("X-Original-Method")
	peer := r.Header.Get("X-Aegis-Peer")
	app := r.Header.Get("X-Aegis-App")
	host := r.Header.Get("X-Original-Host")
	if host == "" {
		host = r.Host
	}
	proto := r.Header.Get("X-Original-Proto")
	if proto == "" {
		proto = "HTTP/1.1"
	}
	h := r.Header.Clone()
	for _, k := range []string{"X-Original-Uri", "X-Original-Method", "X-Aegis-Peer", "X-Aegis-App", "X-Original-Host", "X-Original-Proto"} {
		h.Del(k)
	}
	if _, _, err := net.SplitHostPort(peer); err != nil && peer != "" {
		peer = net.JoinHostPort(peer, "0")
	}
	path, query, _ := strings.Cut(uri, "?")
	pd, id := s.check(s.appFor(host, app), method, path, query, proto, host, peer, h, nil)
	w.Header().Set("X-Aegis-Request-Id", id)
	if pd.action == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("X-Aegis-Action", pd.action)
	w.WriteHeader(http.StatusForbidden)
}

func parseFloat(s string) (float64, error) { return strconv.ParseFloat(strings.TrimSpace(s), 64) }
