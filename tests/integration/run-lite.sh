#!/usr/bin/env bash
# End-to-end test of the Lite profile on one machine, without Docker:
# control-plane + demo app + {Caddy adapter | Nginx adapter | Envoy adapter}.
# For each gateway: fresh control plane (enforce-mode lab policy), functional
# checks, then the Attack Lab and the eval report.
#
#   GATEWAYS="caddy nginx envoy" tests/integration/run-lite.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
RUN="$ROOT/.run"
BIN="$RUN/bin"
export PATH="/opt/homebrew/bin:$PATH"
GATEWAYS="${GATEWAYS:-caddy nginx envoy}"
CP=http://127.0.0.1:8480
TOK_A=alice-token-lab TOK_B=bob-token-lab TOK_C=carol-token-lab
GWTOK=gw-token-lab
PASS=0 FAIL=0
PIDS=()
mkdir -p "$RUN/logs" "$ROOT/eval/reports"
SUMMARY="$RUN/e2e-summary.txt"; : > "$SUMMARY"

log()  { printf '%s\n' "$*" | tee -a "$SUMMARY"; }
ok()   { PASS=$((PASS+1)); log "  PASS  $*"; }
bad()  { FAIL=$((FAIL+1)); log "  FAIL  $*"; }
check(){ local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
wait_http(){ for _ in $(seq 1 100); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; return 1; }
cleanup(){ for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done; nginx -p "$RUN/nginx" -c nginx.conf -s stop 2>/dev/null; sleep 0.5; PIDS=(); }
trap cleanup EXIT
adm(){ local tok="$1"; shift; curl -sS -H "Authorization: Bearer $tok" "$@"; }

build(){
  log "== build"
  (cd "$ROOT" && go build -o "$BIN/control-plane" ./services/control-plane && go build -o "$BIN/decision-service" ./services/decision-service \
    && go build -o "$BIN/demoapp" ./lab/demoapp && go build -o "$BIN/attacker" ./lab/attacker && go build -o "$BIN/eval" ./lab/eval \
    && go build -o "$BIN/aegis-caddy" ./cmd/aegis-caddy) || { log "build failed"; exit 1; }
}

start_cp(){
  local gw="$1"
  rm -rf "$RUN/cp-$gw"; mkdir -p "$RUN/cp-$gw"
  sed 's/^  mode: shadow /  mode: enforce/' "$ROOT/deploy/policies/recon-baseline.yaml" > "$RUN/cp-$gw/lab-policy.yaml"
  AEGIS_ADMIN_TOKENS="alice:$TOK_A,bob:$TOK_B,carol:$TOK_C" AEGIS_GATEWAY_TOKEN=$GWTOK AEGIS_DATA_DIR="$RUN/cp-$gw" \
    AEGIS_BOOTSTRAP_POLICY="$RUN/cp-$gw/lab-policy.yaml" "$BIN/control-plane" >"$RUN/logs/cp-$gw.log" 2>&1 &
  PIDS+=($!)
  wait_http $CP/healthz || { log "control-plane did not start"; exit 1; }
  PUB="$(cat "$RUN/cp-$gw/policy-signing.pub")"
}

start_decision(){
  local gw="$1"
  AEGIS_CONTROL_PLANE=$CP AEGIS_GATEWAY_ID="gw-$gw-1" AEGIS_GATEWAY_TOKEN=$GWTOK AEGIS_PUBLIC_KEYS="$PUB" AEGIS_LAB_MODE=1 \
    AEGIS_DEFAULT_APP=demo-portal AEGIS_ADAPTER_TYPE="$gw" AEGIS_CACHE_FILE="$RUN/cp-$gw/ds-snapshot.json" \
    "$BIN/decision-service" >"$RUN/logs/decision-$gw.log" 2>&1 &
  PIDS+=($!)
  wait_http http://127.0.0.1:9192/healthz || { log "decision-service not ready"; exit 1; }
}

start_gateway(){
  local gw="$1"
  case "$gw" in
    caddy)
      AEGIS_CONTROL_PLANE=$CP AEGIS_GATEWAY_TOKEN=$GWTOK AEGIS_PUBLIC_KEY="$PUB" AEGIS_CACHE_FILE="$RUN/cp-caddy/caddy-snapshot.json" \
        "$BIN/aegis-caddy" run --config "$ROOT/adapters/caddy/Caddyfile.example" --adapter caddyfile >"$RUN/logs/caddy.log" 2>&1 &
      PIDS+=($!); PORT=8081 ;;
    nginx)
      start_decision nginx
      rm -rf "$RUN/nginx"; mkdir -p "$RUN/nginx"
      cp "$ROOT"/adapters/nginx/aegismesh*.conf "$RUN/nginx/"; cp "$ROOT/adapters/nginx/nginx.example.conf" "$RUN/nginx/nginx.conf"
      nginx -p "$RUN/nginx" -c nginx.conf >"$RUN/logs/nginx.log" 2>&1 || { log "nginx failed: $(cat "$RUN/logs/nginx.log")"; exit 1; }
      PORT=8082 ;;
    envoy)
      start_decision envoy
      envoy -c "$ROOT/adapters/envoy/envoy.yaml" --base-id 37 --log-level warn >"$RUN/logs/envoy.log" 2>&1 &
      PIDS+=($!); PORT=8083 ;;
  esac
  GW=http://127.0.0.1:$PORT
  wait_http "$GW/healthz" || { log "$gw did not start"; tail -20 "$RUN/logs/$gw.log"; exit 1; }
}

# curl from a chosen client IP (XFF from trusted loopback).
c(){ local ip="$1"; shift; curl -sS -m 40 -H "Host: portal.lab" -H "X-Forwarded-For: $ip" -H "User-Agent: ${UA:-Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/131.0 Safari/537.36}" -H "Accept: text/html" -H "Accept-Language: vi" -H "Accept-Encoding: identity" -H "Sec-Fetch-Mode: navigate" "$@"; }

functional(){
  local gw="$1"
  log "== functional checks ($gw)"
  check "$gw: home page 200 through gateway"        test "$(c 100.99.0.1 -o /dev/null -w '%{http_code}' $GW/)" = 200
  check "$gw: health check 200"                     test "$(c 100.99.0.1 -o /dev/null -w '%{http_code}' $GW/healthz)" = 200
  local env; env="$(UA=curl/8.7 c 100.99.0.2 $GW/.env)"
  check "$gw: honeytoken /.env serves decoy with canary creds" grep -q 'AWS_ACCESS_KEY_ID=AKIA' <<<"$env"
  check "$gw: honeytoken hitter is deceived on next real page" grep -q '/internal-archive' <<<"$(UA=curl/8.7 c 100.99.0.2 $GW/about)"
  check "$gw: deny/deceive responses do not reveal AegisMesh" bash -c "! grep -qi aegis <<<\"\$(UA=curl/8.7 curl -sS -H 'X-Forwarded-For: 100.99.0.2' -D - $GW/about)\""
  local key; key="$(sed -n 's/^PAYMENT_API_KEY=//p' <<<"$env")"
  local code; code="$(c 100.99.7.7 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $key" $GW/api/me)"
  check "$gw: canary credential reused from another IP is denied (got $code)" test "$code" = 404
  check "$gw: clean visitor still gets /about 200 (no collateral)" test "$(c 100.99.0.3 -o /dev/null -w '%{http_code}' $GW/about)" = 200
  local sq; sq="$(c 100.99.0.4 -o /dev/null -w '%{http_code}' "$GW/api/reports/1?file=../../../../etc/passwd")"
  check "$gw: admin route denied for risky client after probes" bash -c "
    for p in /.git/config /wp-admin/ /actuator/env /server-status; do curl -s -o /dev/null -H 'X-Forwarded-For: 100.99.0.5' -H 'User-Agent: zgrab/0.x' $GW\$p; done
    test \"\$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 100.99.0.5' -H 'User-Agent: zgrab/0.x' $GW/admin/users)\" = 404"
  if [ "$gw" = caddy ]; then
    check "$gw: egress blocks leaked DB secret (generic 500)" bash -c "test \"\$(curl -s -H 'X-Forwarded-For: 100.99.0.6' -H 'User-Agent: Mozilla/5.0 Firefox/133.0' -H 'Accept-Language: vi' -H 'Accept: */*' -H 'Accept-Encoding: gzip' '$GW/api/search?q=__debug_dump')\" = '{\"error\":\"internal error\"}'"
    check "$gw: egress masks SQL error / stack trace" bash -c "! curl -s -H 'X-Forwarded-For: 100.99.0.8' -H 'User-Agent: Mozilla/5.0 Firefox/133.0' -H 'Accept-Language: vi' -H 'Accept: */*' -H 'Accept-Encoding: gzip' \"$GW/api/search?q=%27x\" | grep -q SQLSTATE"
    check "$gw: robots.txt carries honeytoken Disallow hints" grep -q 'Disallow: /config.bak' <<<"$(c 100.99.0.9 $GW/robots.txt)"
    check "$gw: hidden link injected into public HTML" grep -q 'aria-hidden="true"' <<<"$(c 100.99.0.9 $GW/)"
    check "$gw: unmatched path returns the app's own 404 page" grep -q 'Không tìm thấy' <<<"$(c 100.99.0.10 $GW/nope-404)"
  fi
  sleep 3
  local ev; ev="$(adm $TOK_A "$CP/api/v1/events?minutes=10&limit=2000")"
  check "$gw: events reach the control plane" jq -e '.items|length>5' <<<"$ev"
  check "$gw: events carry pseudonymous IPs only (no raw client IP)" bash -c "! grep -q '100\.99\.0\.' <<<'$(jq -c '[.items[]|.client]' <<<"$ev")'"
  check "$gw: canary reuse recorded as R-CANARY-001" jq -e '[.items[]|select(.rule_id=="R-CANARY-001")]|length>0' <<<"$ev"
  check "$gw: WAF (CRS) scored the traversal request (http $sq)" jq -e '[.items[]|select((.waf_rule_ids|index("930120")) or (.waf_rule_ids|index("930100")))]|length>0' <<<"$ev"
  check "$gw: gateway heartbeat registered" jq -e "[.items[]|select(.id|test(\"$gw\"))]|length>0" <<<"$(adm $TOK_A $CP/api/v1/gateways)"
  check "$gw: incident opened for canary reuse" jq -e '[.items[]|select(.severity=="critical")]|length>0' <<<"$(adm $TOK_A $CP/api/v1/incidents)"
}

workflow(){
  log "== control-plane workflows"
  local doc; doc="$(sed 's/R-MONITOR-008/R-MONITOR-009/' "$RUN/cp-caddy/lab-policy.yaml")"
  local id; id="$(adm $TOK_A -X POST -H 'Content-Type: application/yaml' --data-binary "$doc" $CP/api/v1/policies | jq -r .id)"
  check "policy: draft created by alice (id=$id)" test -n "$id" -a "$id" != null
  check "policy: publish without backtest is refused (412)" test "$(adm $TOK_B -o /dev/null -w '%{http_code}' -X POST $CP/api/v1/policies/$id/publish)" = 412
  check "policy: backtest runs on recorded traffic" jq -e '.events>0' <<<"$(adm $TOK_A -X POST $CP/api/v1/policies/$id/backtest)"
  check "policy: author cannot publish own policy (two-person, 403)" test "$(adm $TOK_A -o /dev/null -w '%{http_code}' -X POST $CP/api/v1/policies/$id/publish)" = 403
  local pub; pub="$(adm $TOK_B -X POST $CP/api/v1/policies/$id/publish)"
  check "policy: bob publishes signed snapshot" jq -e '.published==true' <<<"$pub"
  local newv; newv="$(jq -r .snapshot_version <<<"$pub")"
  check "policy: gateway picks up new snapshot within 8s ($newv)" bash -c "for i in \$(seq 1 16); do adm(){ curl -sS -H 'Authorization: Bearer $TOK_A' \"\$@\"; }; adm $CP/api/v1/gateways | jq -e '[.items[]|select(.policy_version==\"$newv\")]|length>0' >/dev/null && exit 0; sleep 0.5; done; exit 1"
  local bad; bad="$(printf '%s' "$doc" | sed 's/ttl: 3600, bundle/ttl: 999999, bundle/')"
  local bid; bid="$(adm $TOK_A -X POST -H 'Content-Type: application/yaml' --data-binary "$bad" $CP/api/v1/policies | jq -r .id)"
  check "policy: validation rejects T1 rule with TTL > 24h" jq -e '.valid==false' <<<"$(adm $TOK_A -X POST $CP/api/v1/policies/$bid/validate)"
  check "policy: rollback to previous policy" jq -e '.snapshot_version' <<<"$(adm $TOK_A -X POST $CP/api/v1/policies/1/rollback)"
  # Actions: T2 needs two approvers other than the proposer.
  local inc; inc="$(adm $TOK_A $CP/api/v1/incidents | jq -r '.items[0].id')"
  local act; act="$(adm $TOK_A -X POST -H 'Idempotency-Key: e2e-1' -d '{"action_type":"block","target":"subnet:abc123","ttl":3600,"reason":"e2e"}' $CP/api/v1/incidents/$inc/actions/propose)"
  local aid; aid="$(jq -r .id <<<"$act")"
  check "action: subnet block is classified T2" test "$(jq -r .tier <<<"$act")" = T2
  check "action: idempotency key returns the same action" test "$(adm $TOK_A -X POST -H 'Idempotency-Key: e2e-1' -d '{"action_type":"block","target":"subnet:abc123","ttl":3600}' $CP/api/v1/incidents/$inc/actions/propose | jq -r .id)" = "$aid"
  check "action: proposer cannot approve (403)" test "$(adm $TOK_A -o /dev/null -w '%{http_code}' -X POST $CP/api/v1/actions/$aid/approve)" = 403
  adm $TOK_B -X POST $CP/api/v1/actions/$aid/approve >/dev/null
  check "action: one approval is not enough for T2 (409 on execute)" test "$(adm $TOK_B -o /dev/null -w '%{http_code}' -X POST $CP/api/v1/actions/$aid/execute)" = 409
  adm $TOK_C -X POST $CP/api/v1/actions/$aid/approve >/dev/null
  check "action: executes after second approver" jq -e '.status=="executed"' <<<"$(adm $TOK_C -X POST $CP/api/v1/actions/$aid/execute)"
  check "action: rollback revokes the feed decision" jq -e '.status=="rolled_back"' <<<"$(adm $TOK_A -X POST $CP/api/v1/actions/$aid/rollback)"
  check "feed: direct T1 decision rejects subnet target" test "$(adm $TOK_A -o /dev/null -w '%{http_code}' -X POST -d '{"entity_key":"subnet:x","action":"DENY","ttl_seconds":60}' $CP/api/v1/entity-decisions)" = 422
  local d; d="$(adm $TOK_A -X POST -d '{"entity_key":"ip:e2e","action":"DENY","ttl_seconds":120,"reason_code":"E2E"}' $CP/api/v1/entity-decisions)"
  check "feed: manual DENY issued with TTL" jq -e '.ttl_seconds==120 and .tier=="T1"' <<<"$d"
  check "feed: revoke (unblock false positive)" jq -e '.kind=="revoke"' <<<"$(adm $TOK_A -X DELETE "$CP/api/v1/entity-decisions/$(jq -r .id <<<"$d")?reason=e2e")"
  check "audit: actions are audited" jq -e '[.items[]|select(.action=="action.execute")]|length>0' <<<"$(adm $TOK_A $CP/api/v1/audit)"
}

attack(){
  local gw="$1" net="$2"
  log "== attack lab ($gw)"
  "$BIN/attacker" -target "$GW" -net "$net" -out "$RUN/attacker-$gw.json" 2>&1 | tee -a "$SUMMARY"
  sleep 4
  AEGIS_ADMIN_TOKEN=$TOK_A "$BIN/eval" -cp $CP -minutes 15 -gateway "gw-$gw-1" -out "$ROOT/eval/reports" -name "lab-$gw" | tee -a "$SUMMARY"
}

build
"$BIN/demoapp" >"$RUN/logs/demoapp.log" 2>&1 & PIDS+=($!)
wait_http http://127.0.0.1:9000/healthz || exit 1
DEMO_PID=${PIDS[0]}
n=1
for gw in $GATEWAYS; do
  log ""; log "######## $gw ########"
  start_cp "$gw"
  start_gateway "$gw"
  functional "$gw"
  [ "$gw" = caddy ] && workflow
  attack "$gw" "$n"
  n=$((n+1))
  for p in "${PIDS[@]}"; do [ "$p" != "$DEMO_PID" ] && kill "$p" 2>/dev/null; done
  [ "$gw" = nginx ] && nginx -p "$RUN/nginx" -c nginx.conf -s stop 2>/dev/null
  PIDS=("$DEMO_PID"); sleep 1
done
log ""; log "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
