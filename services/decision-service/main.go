// Command decision-service is the node-local AegisMesh Decision Service
// (§4.2, ADR-002), deployed as a DaemonSet (K8s) or sidecar (Lite). It
// serves adapters that cannot embed the engine in-process:
//
//   - Envoy:  gRPC ext_authz (envoy.service.auth.v3.Authorization) + Access
//     Log Service (envoy.service.accesslog.v3) for post-response events.
//   - Nginx:  HTTP auth_request endpoint (/nginx/auth) + JSON access log
//     over syslog (UDP) for post-response events.
//   - Both:   /respond — the deception/deny responder that blocked requests
//     are routed to (labyrinth, honeytokens, tarpit, app-404, 429, PoW).
//
// The check path only classifies and decides (no sleeping, no LLM, no
// network); all delays and decoy content happen on /respond so the ext_authz
// timeout can stay in the low milliseconds.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"

	"aegismesh.local/aegismesh/pkg/engine"
	"aegismesh.local/aegismesh/pkg/eventsink"
	"aegismesh.local/aegismesh/pkg/snapshotsync"
	"aegismesh.local/aegismesh/pkg/waf"
)

const Version = "0.1.0"

type Service struct {
	log        *slog.Logger
	eng        *engine.Engine
	sink       *eventsink.Sink
	waf        *waf.WAF
	pending    *pendingStore
	defaultApp string
	hostApps   map[string]string // host -> app id
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	grpcAddr := flag.String("grpc", env("AEGIS_GRPC_LISTEN", "127.0.0.1:9191"), "ext_authz + ALS gRPC listen address (or unix:/path)")
	httpAddr := flag.String("http", env("AEGIS_HTTP_LISTEN", "127.0.0.1:9192"), "nginx auth_request + responder HTTP listen address")
	syslogAddr := flag.String("syslog", env("AEGIS_SYSLOG_LISTEN", "127.0.0.1:5140"), "UDP syslog listener for nginx JSON access logs (empty = off)")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cp := env("AEGIS_CONTROL_PLANE", "http://127.0.0.1:8480")
	gwID := env("AEGIS_GATEWAY_ID", "gw-decision-1")
	token := env("AEGIS_GATEWAY_TOKEN", "")
	keys := strings.Split(env("AEGIS_PUBLIC_KEYS", ""), ",")
	s := &Service{
		log: log, pending: newPendingStore(),
		eng:        engine.New(engine.Options{GatewayID: gwID, LabMode: env("AEGIS_LAB_MODE", "") == "1"}),
		defaultApp: env("AEGIS_DEFAULT_APP", ""),
		hostApps:   parseHostApps(env("AEGIS_HOST_APPS", "")),
	}
	if env("AEGIS_WAF", "on") == "on" {
		w, err := waf.New(1, 64*1024, "")
		if err != nil {
			log.Error("waf", "err", err)
			os.Exit(1)
		}
		s.waf = w
	}
	sc, err := snapshotsync.New(snapshotsync.Config{ControlPlane: cp, GatewayID: gwID, AdapterType: env("AEGIS_ADAPTER_TYPE", "decision-service"),
		Version: Version, Token: token, PublicKeys: keys, CacheFile: env("AEGIS_CACHE_FILE", ""), Log: log}, s.eng)
	if err != nil {
		log.Error("sync", "err", err)
		os.Exit(1)
	}
	s.sink = eventsink.New(cp, token, 20_000, 200, time.Second)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go sc.Run(ctx)
	go s.sink.Run(ctx)
	go s.pending.reap(ctx, s.finalize)

	// gRPC: ext_authz + ALS.
	gl, err := listen(*grpcAddr)
	if err != nil {
		log.Error("grpc listen", "err", err)
		os.Exit(1)
	}
	gs := grpc.NewServer()
	authv3.RegisterAuthorizationServer(gs, &extAuthz{s: s})
	accesslogv3.RegisterAccessLogServiceServer(gs, &als{s: s})
	go gs.Serve(gl)

	if *syslogAddr != "" {
		go s.syslogLoop(ctx, *syslogAddr)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/nginx/auth", s.nginxAuth)
	mux.HandleFunc("/respond", s.respond)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if !s.eng.Ready() {
			http.Error(w, "no policy", 503)
			return
		}
		w.Write([]byte("ok " + s.eng.PolicyVersion()))
	})
	hl, err := listen(*httpAddr)
	if err != nil {
		log.Error("http listen", "err", err)
		os.Exit(1)
	}
	hs := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go hs.Serve(hl)
	log.Info("aegismesh decision-service up", "grpc", *grpcAddr, "http", *httpAddr, "syslog", *syslogAddr, "gateway", gwID)
	<-ctx.Done()
	gs.GracefulStop()
	sh, c := context.WithTimeout(context.Background(), 3*time.Second)
	defer c()
	hs.Shutdown(sh)
}

func listen(addr string) (net.Listener, error) {
	if strings.HasPrefix(addr, "unix:") {
		p := strings.TrimPrefix(addr, "unix:")
		os.Remove(p)
		return net.Listen("unix", p)
	}
	return net.Listen("tcp", addr)
}

func parseHostApps(s string) map[string]string {
	m := map[string]string{}
	for _, kv := range strings.Split(s, ",") {
		if h, a, ok := strings.Cut(strings.TrimSpace(kv), "="); ok {
			m[strings.ToLower(h)] = a
		}
	}
	return m
}

func (s *Service) appFor(host, explicit string) string {
	if explicit != "" {
		return explicit
	}
	h := strings.ToLower(host)
	if i := strings.LastIndexByte(h, ':'); i > 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	if a, ok := s.hostApps[h]; ok {
		return a
	}
	return s.defaultApp
}
