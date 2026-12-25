// Package snapshotsync keeps a node's engine in step with the control plane:
// it pulls signed policy snapshots (slow channel) and streams the decision
// feed (fast channel), verifying signatures on both (§2.2, §11.2).
package snapshotsync

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"aegismesh.local/aegismesh/pkg/contract"
	"aegismesh.local/aegismesh/pkg/engine"
	"aegismesh.local/aegismesh/pkg/policy"
)

type Config struct {
	ControlPlane string // http://control-plane:8080
	GatewayID    string
	AdapterType  string // caddy | envoy-ext-authz
	Version      string
	Token        string   // gateway bearer token (mTLS in K8s)
	PublicKeys   []string // trusted Ed25519 public keys (base64)
	CacheFile    string   // last good snapshot, survives control-plane outages
	PollInterval time.Duration
	Log          *slog.Logger
}

type Client struct {
	cfg      Config
	eng      *engine.Engine
	verifier *policy.Verifier
	http     *http.Client
	etag     string
	kick     chan struct{}
}

func New(cfg Config, eng *engine.Engine) (*Client, error) {
	if cfg.PollInterval == 0 {
		cfg.PollInterval = 3 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	v, err := policy.NewVerifier(cfg.PublicKeys...)
	if err != nil {
		return nil, fmt.Errorf("snapshotsync: %w", err)
	}
	eng.Feed.SetVerifier(v)
	return &Client{cfg: cfg, eng: eng, verifier: v, http: &http.Client{Timeout: 10 * time.Second}, kick: make(chan struct{}, 1)}, nil
}

// LoadCache installs the cached snapshot if it is still valid.
func (c *Client) LoadCache() error {
	if c.cfg.CacheFile == "" {
		return nil
	}
	b, err := os.ReadFile(c.cfg.CacheFile)
	if err != nil {
		return err
	}
	return c.install(b, false)
}

func (c *Client) install(b []byte, persist bool) error {
	var snap policy.Snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return err
	}
	if err := c.verifier.VerifySnapshot(snap, time.Now()); err != nil {
		return err
	}
	if snap.Body.Version == c.eng.PolicyVersion() {
		return nil
	}
	if err := c.eng.Load(&snap); err != nil {
		return err
	}
	c.cfg.Log.Info("aegismesh: policy snapshot installed", "version", snap.Body.Version, "policy", snap.Body.PolicyName)
	select {
	case c.kick <- struct{}{}: // report the new version promptly
	default:
	}
	if persist && c.cfg.CacheFile != "" {
		tmp := c.cfg.CacheFile + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			os.Rename(tmp, c.cfg.CacheFile)
		}
	}
	return nil
}

func (c *Client) req(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	r, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.cfg.ControlPlane, "/")+path, body)
	if err != nil {
		return nil, err
	}
	if c.cfg.Token != "" {
		r.Header.Set("Authorization", "Bearer "+c.cfg.Token)
	}
	return r, nil
}

// PollOnce fetches the snapshot (ETag-conditional).
func (c *Client) PollOnce(ctx context.Context) error {
	r, err := c.req(ctx, "GET", "/api/v1/gateways/"+c.cfg.GatewayID+"/policy-snapshot", nil)
	if err != nil {
		return err
	}
	if c.etag != "" {
		r.Header.Set("If-None-Match", c.etag)
	}
	resp, err := c.http.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("snapshot: HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if err := c.install(b, true); err != nil {
		return err
	}
	c.etag = resp.Header.Get("ETag")
	return nil
}

// Run polls snapshots, streams the feed and sends heartbeats until ctx ends.
func (c *Client) Run(ctx context.Context) {
	if err := c.LoadCache(); err != nil && !os.IsNotExist(err) {
		c.cfg.Log.Warn("aegismesh: cached snapshot rejected", "err", err)
	}
	go c.feedLoop(ctx)
	go c.heartbeatLoop(ctx)
	t := time.NewTicker(c.cfg.PollInterval)
	defer t.Stop()
	for {
		if err := c.PollOnce(ctx); err != nil && ctx.Err() == nil {
			c.cfg.Log.Warn("aegismesh: snapshot poll failed (keeping last good policy)", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (c *Client) feedLoop(ctx context.Context) {
	backoff := time.Second
	gc := time.NewTicker(30 * time.Second)
	defer gc.Stop()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-gc.C:
				c.eng.Feed.GC()
				c.eng.Local.Sweep()
			}
		}
	}()
	for ctx.Err() == nil {
		err := c.streamFeed(ctx)
		if ctx.Err() != nil {
			return
		}
		c.cfg.Log.Warn("aegismesh: decision feed disconnected; live decisions persist until TTL", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// streamFeed consumes Server-Sent Events: each "data:" line is a FeedBatch.
func (c *Client) streamFeed(ctx context.Context) error {
	since := c.eng.Feed.Seq()
	r, err := c.req(ctx, "GET", "/api/v1/gateways/"+c.cfg.GatewayID+"/decision-feed?since="+strconv.FormatInt(since, 10), nil)
	if err != nil {
		return err
	}
	r.Header.Set("Accept", "text/event-stream")
	hc := &http.Client{} // no timeout: long-lived stream
	resp, err := hc.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("feed: HTTP %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if !bytes.HasPrefix(line, []byte("data: ")) {
			continue
		}
		var b contract.FeedBatch
		if err := json.Unmarshal(line[6:], &b); err != nil {
			continue
		}
		if err := c.eng.Feed.Apply(b); err != nil {
			c.cfg.Log.Error("aegismesh: feed batch rejected", "err", err)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return io.EOF
}

func (c *Client) heartbeatLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		c.heartbeat(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.kick:
		}
	}
}

func (c *Client) heartbeat(ctx context.Context) {
	d, rk := c.eng.Feed.Counts()
	s := &c.eng.Stats
	body, _ := json.Marshal(map[string]any{
		"gateway_id": c.cfg.GatewayID, "adapter_type": c.cfg.AdapterType, "version": c.cfg.Version,
		"policy_version": c.eng.PolicyVersion(), "feed_version": strconv.FormatInt(c.eng.Feed.Seq(), 10),
		"stats": map[string]int64{"requests": s.Requests.Load(), "denied": s.Denied.Load(), "deceived": s.Deceived.Load(),
			"tarpitted": s.Tarpitted.Load(), "rate_limited": s.RateLimited.Load(), "challenged": s.Challenged.Load(),
			"honey_hits": s.HoneyHits.Load(), "canary_hits": s.CanaryHits.Load(), "feed_decisions": int64(d), "feed_risks": int64(rk),
			"local_entities": int64(c.eng.Local.Len())},
	})
	r, err := c.req(ctx, "POST", "/api/v1/gateways/"+c.cfg.GatewayID+"/heartbeat", bytes.NewReader(body))
	if err != nil {
		return
	}
	r.Header.Set("Content-Type", "application/json")
	if resp, err := c.http.Do(r); err == nil {
		resp.Body.Close()
	}
}
