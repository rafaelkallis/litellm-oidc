# Test Suite Specification: `litellm-oidc-companion`

This document defines the acceptance, unit, integration, and end-to-end test cases required to verify that `litellm-oidc-companion` meets all functional and non-functional requirements in `litellm_oidc_companion_spec.md`. Passing this suite is the verification gate that all specified functionality is implemented.

---

## 1. Test Conventions & Harness Requirements

- **Mock Upstream LiteLLM Server:** An HTTP/HTTPS test server that records received request method, path, query string, headers, and body bytes, supports configurable status codes, supports Server-Sent Events (`text/event-stream`) and chunked responses, and detects client disconnects (`r.Context().Done()`).
- **Mock OIDC / JWKS Server:** A test server exposing `/.well-known/openid-configuration` and `/jwks.json` with RSA/EC signing keys, supporting key rotation, unknown `kid` triggers, and configurable response delays/errors.
- **Test Clock / Token Minting:** Helper to sign valid and invalid JWTs with custom `iss`, `aud`, `sub`, `exp`, `nbf`, `iat`, `kid`, and arbitrary claim structures (strings, arrays, nested objects).
- **Log & Metrics Capture:** Capture structured JSON logs emitted by the companion service and scrape `/metrics` (Prometheus exposition format) during test runs.

---

## 2. FR-1: OIDC JWT Authentication Tests

| ID | Test Name | Setup / Input | Expected Result |
| :--- | :--- | :--- | :--- |
| `TC-AUTH-01` | Valid JWT accepted | Valid signed JWT matching configured `issuer_url`, `audiences`, and active JWKS key; future `exp`, past/current `nbf`. | Request passes auth and is forwarded to upstream LiteLLM. |
| `TC-AUTH-02` | Missing Authorization header | Request with no `Authorization` header. | Returns `401 Unauthorized` with `WWW-Authenticate: Bearer`; upstream not called. |
| `TC-AUTH-03` | Malformed Authorization scheme or token | `Authorization: Basic ...`, `Authorization: Bearer`, or `Authorization: Bearer not-a-jwt`. | Returns `401 Unauthorized` with `WWW-Authenticate: Bearer`; upstream not called. |
| `TC-AUTH-04` | Invalid signature | JWT signed with an untrusted private key. | Returns `401 Unauthorized`; upstream not called. |
| `TC-AUTH-05` | Expired token (`exp` in past) | JWT with `exp` in the past (outside any allowed clock skew). | Returns `401 Unauthorized`; upstream not called. |
| `TC-AUTH-06` | Not-yet-valid token (`nbf` in future) | JWT with `nbf` in the future. | Returns `401 Unauthorized`; upstream not called. |
| `TC-AUTH-07` | Issuer mismatch (`iss`) | Validly signed JWT with `iss` not matching `oidc.issuer_url`. | Returns `401 Unauthorized`; upstream not called. |
| `TC-AUTH-08` | Audience mismatch (`aud`) | Validly signed JWT with `aud` not containing any configured `oidc.audiences`. | Returns `401 Unauthorized`; upstream not called. |
| `TC-AUTH-09` | JWKS caching avoids repeated fetches | Send 20 valid requests sequentially using cached key. | JWKS endpoint is fetched once (or only per refresh interval), not 20 times. |
| `TC-AUTH-10` | Unknown `kid` triggers JWKS refresh | Rotate signing key on mock JWKS server; send request with new `kid`. | Companion refreshes JWKS on `kid` miss and accepts the valid token signed with the new key. |
| `TC-AUTH-11` | JWKS refresh cooldown prevents storm | Send 20 requests with an unknown/bogus `kid` within `jwks_min_refresh_cooldown`. | JWKS refresh attempts are throttled/coalesced according to cooldown rather than hammering JWKS on every request. |
| `TC-AUTH-12` | JWKS endpoint unavailable at startup / runtime | JWKS endpoint returns `500` or times out. | `/readyz` reflects unready state when initial JWKS cannot be loaded; failing JWKS refresh does not wipe out previously cached valid keys. |

---

## 3. FR-2: Claim Extraction & Hierarchy Resolution Tests

| ID | Test Name | Setup / Input | Expected Result |
| :--- | :--- | :--- | :--- |
| `TC-MAP-01` | Standard user & org extraction | JWT with `sub: "user-123"`, `org_id: "org-acme"`, `email: "dev@acme.io"`. | `user_id` resolves to `"user-123"`, `org_id` to `"org-acme"`, `email` captured for metadata. |
| `TC-MAP-02` | Client ID from `azp` / `client_id` / `client` | Test tokens with `azp: "claude-code"`, or `client_id: "cli-tool"`, or `client: "cursor"`. | Companion resolves `client_id` in configured claim precedence order. |
| `TC-MAP-03` | Client ID fallback to default | Token has none of the configured `client_id_claims` and no allowed client header. | `client_id` falls back to `mapping.default_client_id`. |
| `TC-MAP-04` | Team extraction from array claim | JWT has `teams: ["team-platform", "team-core"]`. | Companion resolves `team_id` deterministically (e.g., first matching/allowed team). |
| `TC-MAP-05` | Default org & team fallback | JWT omits `org_id` and `teams`. | `org_id` and `team_id` fall back to `default_org_id` and `default_team_id`. |
| `TC-MAP-06` | Project resolved from header | Request includes `x-project-id: "proj-payments"` and it is allowed for the org. | `project_id` resolves to `"proj-payments"`. |
| `TC-MAP-07` | Missing project with `default` policy | `missing_project_policy: "default"`, no `x-project-id` header. | `project_id` resolves to `default_project_id`. |
| `TC-MAP-08` | Missing project with `reject` policy | `missing_project_policy: "reject"`, no `x-project-id` header. | Request is rejected with `400 Bad Request` (or `403` per config) before reaching upstream. |
| `TC-MAP-09` | Disallowed project rejected | `allowed_projects_by_org` restricts `org-acme` to `["proj-a"]`; request sends `x-project-id: "proj-b"`. | Request is rejected with `403 Forbidden` (or configured status) and not forwarded to LiteLLM. |

---

## 4. FR-3: Header Sanitization & Injection Tests

| ID | Test Name | Setup / Input | Expected Result |
| :--- | :--- | :--- | :--- |
| `TC-HDR-01` | Strip untrusted `x-litellm-*` headers | Client sends `x-litellm-end-user-id: "spoofed"`, `x-litellm-tags: "evil:tag"`, `x-litellm-spend-logs-metadata: "{\"org_id\":\"hack\"}"`. | All incoming `x-litellm-*` headers are stripped or overwritten from verified JWT claims/config; `"spoofed"` and `"evil:tag"` never reach LiteLLM. |
| `TC-HDR-02` | Client bearer token replaced with service key | Client sends `Authorization: Bearer <oidc-jwt>`. | Upstream request to LiteLLM has `Authorization: Bearer <litellm.service_api_key>`, not the client's OIDC JWT. |
| `TC-HDR-03` | End-user header injected | Valid token with `sub: "u-42"`. | Upstream receives `x-litellm-end-user-id: "u-42"`. |
| `TC-HDR-04` | Spend logs metadata JSON injected | Resolved `org_id`, `team_id`, `project_id`, `client_id`, `auth_sub`. | Upstream receives `x-litellm-spend-logs-metadata` as valid compact JSON containing those fields. |
| `TC-HDR-05` | Tags header formatted per config | `tag_format: ["org:{org_id}", "team:{team_id}", "project:{project_id}", "client:{client_id}"]`. | Upstream receives `x-litellm-tags` matching the exact formatted comma-separated tag list. |
| `TC-HDR-06` | Trace ID preserved or generated | Case A: Request sends `x-trace-id: "trace-abc-123"`. Case B: Request sends no trace header. | Case A: Upstream and response receive `trace-abc-123`. Case B: Non-empty generated trace ID is sent upstream and echoed in response header. |
| `TC-HDR-07` | Optional governance headers injected | Governance/reliability headers enabled in config (e.g., redaction, timeout, retries). | Corresponding `x-litellm-*` headers are present on the upstream request. |

---

## 5. FR-4: Request Body Handling Tests

| ID | Test Name | Setup / Input | Expected Result |
| :--- | :--- | :--- | :--- |
| `TC-BODY-01` | `tags_mode: "strip"` | POST JSON to `/v1/chat/completions` with `{"model":"gpt-4o","tags":["user-tag"],"messages":[]}`. | Upstream JSON body has `"tags"` removed while remaining valid JSON; system tags still sent in `x-litellm-tags`. |
| `TC-BODY-02` | `tags_mode: "merge_allowlisted"` | `allowed_client_tags_prefix: "custom:"`; body sends `tags: ["custom:exp1", "disallowed"]`. | Upstream body retains `"custom:exp1"` and drops `"disallowed"`; header still contains system tags. |
| `TC-BODY-03` | `tags_mode: "overwrite"` | Body sends `tags: ["old"]`. | Upstream body `"tags"` is replaced with resolved system tags. |
| `TC-BODY-04` | `tags_mode: "ignore"` | Body sends `tags: ["keep-me"]`. | Upstream body is untouched with respect to `tags`. |
| `TC-BODY-05` | Content-Length accuracy after JSON mutation | Mutate JSON body so byte length changes; inspect upstream request headers and body. | Upstream receives exact byte count matching `Content-Length` (or valid chunked framing) with no truncation or trailing garbage. |
| `TC-BODY-06` | Non-JSON / multipart / binary passthrough | POST `multipart/form-data` (e.g., `/v1/audio/transcriptions` or `/v1/files`) with `body_policy.enabled: true`. | Payload is streamed without JSON parsing errors or buffering breakage; headers/auth are still applied. |
| `TC-BODY-07` | Oversized JSON body handling | Send JSON payload exceeding `max_json_body_bytes`. | Returns `413 Payload Too Large` (or streams/rejects per policy) without exhausting memory. |

---

## 6. FR-5: Route Filtering & Streaming Proxy Tests

| ID | Test Name | Setup / Input | Expected Result |
| :--- | :--- | :--- | :--- |
| `TC-ROUTE-01` | Standard chat/messages/responses proxy | POST `/v1/chat/completions`, POST `/v1/messages`, POST `/v1/responses`, GET `/v1/models` with query params. | Forwarded to matching path + query string on LiteLLM; response status, headers, and body returned to client. |
| `TC-ROUTE-02` | SSE streaming (`text/event-stream`) | Upstream streams 5 SSE chunks with delays between chunks over 2+ seconds. | Client receives each SSE event incrementally as it arrives (not buffered until stream completion). |
| `TC-ROUTE-03` | Blocked admin/UI paths rejected | Request to `/ui`, `/key/generate`, `/user/info`, `/team/list`, `/organization/info`, `/config/info`. | Rejected with `403 Forbidden` (or `404 Not Found` per config) before hitting LiteLLM. |
| `TC-ROUTE-04` | Disallowed HTTP method rejected | Request with unsupported method (e.g., `TRACE` or `CONNECT`). | Rejected with `405 Method Not Allowed` or `400 Bad Request`. |
| `TC-ROUTE-05` | Client disconnects mid-stream | Client closes connection while SSE stream is active. | Companion cancels upstream context promptly; mock upstream observes context cancellation and no goroutine/FD leak occurs. |
| `TC-ROUTE-06` | Upstream 5xx / timeout handling | Upstream returns `502`/`503` or stalls past configured timeout. | Companion returns appropriate error status and logs failure cleanly without crashing. |

---

## 7. FR-6 & NFR: Observability, Security, Config Reload & Performance Tests

| ID | Test Name | Setup / Input | Expected Result |
| :--- | :--- | :--- | :--- |
| `TC-OBS-01` | Structured access log fields & safety | Complete a request with a valid JWT and prompt body. | Log entry is valid JSON containing `trace_id`, `user_id`, `org_id`, `team_id`, `project_id`, `client_id`, method, path, status, and latency; does **not** contain raw JWT, service API key, or prompt text. |
| `TC-OBS-02` | Liveness and readiness probes | Call `/healthz` and `/readyz`. | `/healthz` returns `200 OK` when process is healthy; `/readyz` returns `200 OK` when config and JWKS are ready, and non-`200` when not ready. |
| `TC-OBS-03` | Prometheus `/metrics` endpoint | Make requests across clients/statuses, then scrape `/metrics`. | Returns valid Prometheus metrics including request counts, auth failures, and active stream/latency metrics. |
| `TC-CFG-01` | Hot reload via `SIGHUP` | Update config file (e.g., `default_project_id` or `allowed_projects_by_org`) and send `SIGHUP` while a stream is active. | Active stream completes uninterrupted; subsequent requests use the reloaded configuration. |
| `TC-CFG-02` | Invalid config reload is safe | Write malformed YAML and send `SIGHUP`. | Reload fails safely, logs error, and keeps the last known good configuration active. |
| `TC-NFR-01` | Overhead & memory budget check | Run concurrent load test (e.g., 100+ RPS against fast mock upstream). | Proxy overhead stays low (target `< 5 ms` p99 added latency) and container RSS stays well within budget (target `< 30 MiB` steady state). |
