# AegisMesh — AI-Assisted Cyber Defense Platform (triển khai v0.1)

Hiện thực theo [AegisMesh_Architecture_v1.1.md](../AegisMesh_Architecture_v1.1.md), làm theo thứ tự §20: contract → vertical slice → nhiều adapter → event pipeline/behavior → (AI ở phase sau).

## Có gì trong bản này

| Thành phần | Trạng thái | Vị trí |
|---|---|---|
| Contract v1.1 (DecisionRequest/Response, AccessEvent, EgressFinding, FeedBatch) | ✅ Go types + JSON Schema + protobuf + OpenAPI 3.1 | `pkg/contract`, `contracts/` |
| Policy YAML → CEL → validate → snapshot ký Ed25519, rotation khoá, rollback | ✅ | `pkg/policy` |
| Decision engine node-local (classify, local signals, feed, rule, mode observe/shadow/enforce, health guard, allowlist, verified agent) | ✅ | `pkg/engine` |
| Decision Feed (decision/risk/revoke, tier/TTL bắt buộc, quota breaker, ký theo lô, SSE) | ✅ | `pkg/feed` |
| Deception: honeytoken, canary credential stateless (HMAC), hidden link, robots hint, labyrinth tất định, tarpit có trần | ✅ | `pkg/deception` |
| Egress Inspector: secret, stack trace, PII VN (CCCD có mã tỉnh/thế kỷ, CMND, SĐT, MST, email), canary record, volume | ✅ | `pkg/egress` |
| WAF Coraza v3 + OWASP CRS 4.25 (detection-only, policy quyết định) | ✅ | `pkg/waf` |
| Behavior detector: 404-burst, unmatched-diversity, param-fuzz, error-harvest, doc-then-probe, timing-agent, id-enum, volume; lan truyền fp chống xoay IP; gom incident theo campaign; phân lớp A1–A5 | ✅ | `pkg/signals` |
| Control plane (Lite, 1 binary): policy manager, distributor, feed, ingestion, detector, incident/action (two-person cho T2, idempotency), backtest, audit, console chỉ đọc | ✅ SQLite | `services/control-plane` |
| **Caddy adapter** — module native, engine in-process, WAF, deception, tarpit, egress (block/mask/PII), robots/hidden-link injection, mimic 404 của app | ✅ | `adapters/caddy`, `cmd/aegis-caddy` |
| **Envoy adapter** — ext_authz gRPC + ALS tới decision-service node-local; blocked → re-route tới responder | ✅ | `services/decision-service`, `adapters/envoy/envoy.yaml` |
| **Nginx adapter** — `auth_request` (nginx bản chuẩn, không build lại) + `error_page` → responder; access log JSON qua syslog | ✅ | `adapters/nginx/` |
| Attack Lab: demo app có lỗ hổng cố ý; kịch bản legit + A1–A5; eval (rate, req→detect, IP coverage, FP) + báo cáo HTML | ✅ | `lab/` |
| Profile Lite Docker Compose | ⚠️ đã viết, **chưa chạy** (Docker daemon tắt khi làm) | `deploy/compose/` |
| AI Orchestrator, agent, Rule Engineer, Purple Team, ngân sách LLM (P4–P5) | ❌ chưa làm; feed đã khoá `ai-orchestrator` ở tier T0 | — |
| Kafka/Redpanda/NATS, PostgreSQL, ClickHouse, Redis, Helm/K8s, JA4, Envoy ext_proc egress, Rego | ❌ phase sau (interface đã tách) | — |

## Ma trận parity adapter (đo bằng `tests/integration/run-lite.sh`)

| Năng lực | Caddy | Envoy | Nginx |
|---|---|---|---|
| allow / deny / rate-limit / challenge (PoW) | ✅ in-process | ✅ ext_authz → responder | ✅ auth_request → responder |
| TARPIT / DECEIVE / honeytoken / canary | ✅ | ✅ | ✅ |
| WAF CRS trên header + URI | ✅ | ✅ (decision-service) | ✅ (decision-service) |
| WAF trên body | ✅ (64 KiB) | ✅ (`with_request_body`) | ❌ auth subrequest không mang body |
| Egress (response body) | ✅ | ❌ cần ext_proc (roadmap) | ❌ cần njs/OpenResty |
| Robots hint / hidden link / mimic 404 của app | ✅ | ❌ (404 mặc định) | ❌ (404 mặc định) |
| Event sau response | ✅ | ✅ ALS gRPC | ✅ syslog JSON |

## Chạy thử nhanh (không cần Docker)

```bash
brew install go nginx envoy           # macOS; Linux: dùng package manager tương ứng
tests/integration/run-lite.sh         # build + e2e + Attack Lab cho Caddy, Nginx, Envoy
GATEWAYS=caddy tests/integration/run-lite.sh
open eval/reports/lab-caddy.html      # báo cáo detection theo lớp đối thủ
```

Chạy thủ công:

```bash
go build -o bin/ ./services/... ./lab/... ./cmd/...
AEGIS_ADMIN_TOKENS="alice:<tok>,bob:<tok>,carol:<tok>" AEGIS_GATEWAY_TOKEN=<gw> \
  bin/control-plane -data ./data -bootstrap deploy/policies/recon-baseline.yaml
bin/demoapp &
AEGIS_PUBLIC_KEY=$(cat data/policy-signing.pub) AEGIS_GATEWAY_TOKEN=<gw> \
  bin/aegis-caddy run --config adapters/caddy/Caddyfile.example --adapter caddyfile
# console vận hành: http://127.0.0.1:8480/  (nhập admin token)
```

Policy mặc định `deploy/policies/recon-baseline.yaml` ở **shadow** (route class `admin` enforce). Lab dùng bản sao ở enforce.

## Luồng quyết định

```
request → classify (route/probe/honeytoken/labyrinth, entity keys pseudonymous)
        → local signals (honey, canary, probe, scanner-UA, fp-mismatch, 404-burst, id-enum)
        → WAF CRS → risk (local ⊕ feed; subnet không vào risk.max)
        → rule CEL (strictest wins) ⊕ feed decision → health guard → mode
        → ALLOW (egress wrap) | LOG_ONLY | DENY (giống 404 của app) | DECEIVE | TARPIT | RATE_LIMIT | CHALLENGE
        → AccessEvent (sau response) → control plane → detector → risk hint/incident → feed → mọi node
```

## Nguyên tắc an toàn đã được kiểm bằng test

- Không LLM/mạng trên request path; responder Envoy/Nginx tách khỏi đường check.
- IP thật không rời node (HMAC xoay vòng hằng tuần); event chỉ có pseudonym.
- Phản hồi chặn không lộ AegisMesh/rule ID; jitter thời gian; người dùng đã đăng nhập nhận mã tham chiếu (trừ khi dùng canary).
- Feed từ chối: TTL vượt tier, T1 trên subnet/asn, AI phát DENY, batch bị sửa; quota breaker dừng feed khi bất thường.
- Policy: bắt buộc backtest trước khi publish, người publish khác người soạn, rule DENY không được chạm health.
- Action T2 (subnet/asn, TTL > 24h) cần 2 người duyệt khác người đề xuất; rollback bằng revoke.
- Fingerprint trình duyệt phổ biến và subnet không làm "vạ lây" người dùng hợp lệ (ADR-014).

## Cấu trúc

Theo Phụ lục A: `contracts/ adapters/ services/ pkg/ lab/ deploy/ tests/ eval/ docs/adr/`.
