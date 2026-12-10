# Specification: `litellm-oidc-companion`

## 1. Goal & Scope

### Goal
Build `litellm-oidc-companion`, a low-overhead, stateless, containerized reverse-proxy companion service deployed in Kubernetes directly in front of **LiteLLM Proxy**. It authenticates incoming requests using **Pocket ID** OIDC JWTs, authorizes and normalizes tenant/hierarchy context (`org`, `team`, `project`, `user`, `client`), injects trusted LiteLLM attribution and service-auth headers without requiring LiteLLM enterprise features or custom LiteLLM `custom_auth` hooks, and streams responses back with minimal overhead.

### In Scope
- Validating incoming `Authorization: Bearer <jwt>` OIDC tokens against Pocket ID's OIDC discovery / JWKS endpoint (`iss`, `aud`, `exp`, `nbf`, signature).
- Caching Pocket ID JWKS keys in memory with background refresh and immediate refresh on unknown `kid` (with rate-limited cooldown).
- Extracting user, org, team, and client attributes from configurable JWT claims and resolving/validating `project_id` from configurable sources (request header, query/default, or claim mapping).
- Stripping untrusted incoming `x-litellm-*` headers from clients and injecting trusted LiteLLM service authentication and spend/log/tag/trace headers.
- Streaming HTTP requests and responses (including Server-Sent Events `text/event-stream` and chunked transfer) to and from LiteLLM with low latency and minimal memory buffering.
- Exposing `/healthz` (liveness) and `/readyz` (readiness) endpoints and Prometheus-compatible metrics on a separate or dedicated path.

### Out of Scope
- Replacing **Envoy AI Gateway** at the cluster ingress/edge or mutating Envoy edge policies.
- Modifying LiteLLM source code or installing LiteLLM enterprise licenses / `custom_auth` Python hooks.
- Full financial invoicing, tax calculation, or external customer billing ledgers (handled downstream from LiteLLM spend logs / Langfuse / reporting jobs).
- Serving human browser login UIs or managing Pocket ID users/groups.

---

## 2. Architecture & Request Flow

```text
[Client (e.g., Claude Code)]
       |  Authorization: Bearer <Pocket ID JWT>
       v
[Envoy AI Gateway]  (edge TLS, routing, optional edge rate limits; no header rewrite required)
       |
       v
[litellm-oidc-companion]  (K8s Deployment/Service, internal cluster traffic)
       |  1. Extract & validate Bearer JWT via Pocket ID JWKS
       |  2. Resolve & authorize org_id, team_id, project_id, user_id, client_id
       |  3. Strip incoming x-litellm-* headers; apply configurable body rules (JSON only)
       |  4. Attach LiteLLM service key + x-litellm-end-user-id + metadata + tags + trace-id
       v
[LiteLLM Proxy]  (stock OSS proxy; forwards traces/costs to Langfuse & spend logs)
```

---

## 3. Functional Requirements

### FR-1: OIDC JWT Authentication
- Read bearer token from `Authorization: Bearer <token>`. Return `401 Unauthorized` (`WWW-Authenticate: Bearer`) if missing, malformed, expired, invalid signature, or mismatched `iss` / `aud`.
- Fetch JWKS from configured `oidc.jwks_url` (or discover via `oidc.issuer_url` + `/.well-known/openid-configuration`).
- Cache keys in memory; refresh periodically and on cache miss (`kid` not found), guarding refresh storms with singleflight/mutex and backoff.

### FR-2: Claim Extraction & Hierarchy Resolution
- Extract configured fields from JWT claims (supporting nested claim paths or arrays, e.g., `sub`, `email`, `preferred_username`, `client_id` / `azp`, `org_id`, `teams` / `groups`):
  - `user_id` (required; typically `sub` or configurable claim).
  - `org_id` (configurable claim or static default).
  - `team_id` (configurable claim or first matching group/team; support configurable fallback/default).
  - `client_id` (from `azp` / `client_id` / custom claim, with fallback to request header like `x-client-name` if allowed or `"unknown"`).
  - `project_id` (from configurable header such as `x-project-id` or claim/default; validate against configured allowlist/org-team rules; configurable behavior on missing/disallowed project: `reject` with `400`/`403` or `fallback_default`).

### FR-3: Header Sanitization & Injection
- **Strip on ingress (before forwarding):** Remove all incoming `x-litellm-*` headers (and any configured spoofable identity headers) sent by callers.
- **Inject service auth:** Set `Authorization: Bearer <litellm.service_api_key>` (or configured header name).
- **Populate LiteLLM headers (configurable names/templates):**
  - `x-litellm-end-user-id`: `<user_id>`
  - `x-litellm-spend-logs-metadata`: Compact JSON string containing configured keys, e.g.:
    `{"org_id":"...","team_id":"...","project_id":"...","client_id":"...","auth_sub":"...","email":"..."}`
  - `x-litellm-tags`: Comma-separated normalized tags (configurable format and order), e.g.:
    `org:<org_id>,team:<team_id>,project:<project_id>,client:<client_id>`
  - `x-litellm-trace-id`: Preserve incoming `x-trace-id` / `x-request-id` / `traceparent` trace ID if present and valid; otherwise generate a UUIDv4/ULID and return it in the response header as well.
  - Optional governance/reliability headers if configured (e.g., `x-litellm-enable-message-redaction`, `x-litellm-timeout`, `x-litellm-num-retries`).

### FR-4: Request Body Handling (Configurable)
- Only inspect JSON bodies (`Content-Type` starts with `application/json`) on chat/completion/responses/messages/embedding paths when `body_policy.enabled: true`.
- Never buffer or parse non-JSON / binary / streaming upload payloads (`multipart/form-data`, audio, image edits, file uploads, batch uploads); stream them directly.
- Support configurable modes for `tags` and `user` in JSON bodies: `ignore`, `strip`, `merge_allowlisted` (preserving system-generated `org:`/`team:`/`project:`/`client:` tags), or `overwrite`.
- Keep modified JSON valid and update `Content-Length` accurately (or use chunked transfer encoding).

### FR-5: Route Filtering & Streaming Proxy
- Proxy allowed methods (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`) and paths to `litellm.base_url`, preserving path, query string, and streaming responses (`text/event-stream`, chunked encoding) without buffering full response bodies.
- Block or reject configured admin/management paths (e.g., `/key/*`, `/user/*`, `/team/*`, `/organization/*`, `/global/*`, `/config/*`, `/ui`) with `403` or `404` unless explicitly enabled.

### FR-6: Observability & Health
- Emit structured JSON access/audit logs per request (timestamp, `trace_id`, `user_id`, `org_id`, `team_id`, `project_id`, `client_id`, HTTP method, path, upstream status, latency, error reason—never logging raw JWTs or prompt/completion bodies by default).
- Expose `/healthz` and `/readyz` (checking JWKS readiness / config validity) and `/metrics` (request counts by status/client/org, auth failures, upstream latency, active streams).

---

## 4. Non-Functional Requirements & Concerns

- **Runtime & Resource Footprint:** Implement in **Go** (single static binary, distroless/scratch container image, target `< 30 MiB` steady-state memory and `< 5 ms` p99 proxy overhead excluding upstream LLM latency).
- **Security & Anti-Spoofing:**
  - Never trust client-supplied `x-litellm-*` headers.
  - Enforce network policies in Kubernetes so LiteLLM only accepts traffic from `litellm-oidc-companion` (and authorized internal jobs), not directly from pods/ingress.
  - Never log bearer tokens, API keys, or sensitive payloads in structured logs or error messages.
- **Reliability & Timeouts:**
  - Configure distinct timeouts: short timeout for JWKS/metadata fetches, generous stream/response timeout for long LLM generations/tool loops, and explicit client-disconnect context cancellation so abandoned streams don't leak goroutines or connections.
  - Watch HTTP header size limits (`x-litellm-spend-logs-metadata` should stay compact, e.g., `< 2 KB`).
- **Configurability & Hot Reload:**
  - Support a YAML config file mounted from a Kubernetes `ConfigMap` plus secrets via environment variables (`LITELLM_SERVICE_API_KEY`, etc.), with safe atomic reload on `SIGHUP` or file change without dropping active streams.

---

## 5. Proposed Configuration Schema (Reference)

```yaml
server:
  listen_addr: ":8080"
  read_header_timeout: "5s"
  stream_response_timeout: "300s"
  max_header_bytes: 32768

oidc:
  issuer_url: "https://auth.example.com"
  jwks_url: "https://auth.example.com/.well-known/jwks.json"
  audiences: ["litellm-gateway"]
  jwks_refresh_interval: "15m"
  jwks_min_refresh_cooldown: "10s"

litellm:
  base_url: "http://litellm.ai-stack.svc.cluster.local:4000"
  service_api_key_env: "LITELLM_SERVICE_API_KEY"
  blocked_path_prefixes:
    - "/ui"
    - "/key/"
    - "/user/"
    - "/team/"
    - "/organization/"
    - "/global/"
    - "/spend/"
    - "/config/"

mapping:
  user_id_claim: "sub"
  email_claim: "email"
  client_id_claims: ["azp", "client_id", "client"]
  default_client_id: "unknown-client"
  org_id_claim: "org_id"
  default_org_id: "default-org"
  team_id_claim: "teams"        # if array, picks first matching or mapped team
  default_team_id: "default-team"
  project_header: "x-project-id"
  default_project_id: "default-project"
  missing_project_policy: "default" # "default" | "reject"
  allowed_projects_by_org: {}       # optional map[org_id][]project_id

headers:
  strip_prefixes: ["x-litellm-"]
  end_user_id_header: "x-litellm-end-user-id"
  metadata_header: "x-litellm-spend-logs-metadata"
  tags_header: "x-litellm-tags"
  trace_id_header: "x-litellm-trace-id"
  tag_format:
    - "org:{org_id}"
    - "team:{team_id}"
    - "project:{project_id}"
    - "client:{client_id}"
  governance:                        # optional; off by default (FR-3)
    enabled: false                   # master switch; false emits nothing
    message_redaction: false         # true -> x-litellm-enable-message-redaction: true;
                                     # false/omitted -> no redaction header
    timeout: ""                      # ""/"0"/"0s"/"0.0" -> unset (no header);
                                     # positive duration ("300s") or raw seconds ("300") -> x-litellm-timeout
    num_retries: 0                   # only emitted when > 0; -> x-litellm-num-retries
    enable_message_redaction_header: "x-litellm-enable-message-redaction"
    timeout_header: "x-litellm-timeout"
    num_retries_header: "x-litellm-num-retries"

body_policy:
  enabled: true
  max_json_body_bytes: 4194304
  tags_mode: "merge_allowlisted" # "ignore" | "strip" | "merge_allowlisted" | "overwrite"
  allowed_client_tags_prefix: "" # e.g., "custom:" if allowing safe client tags

observability:
  log_level: "info"
  metrics_path: "/metrics"
  healthz_path: "/healthz"
  readyz_path: "/readyz"
```

---

## 6. Future Work

- **Backend Adapter Abstraction:** Extract header/metadata emission behind an internal `UpstreamMapper` interface so swapping LiteLLM for another gateway (e.g., Bifrost or a custom router) only adds a new mapper implementation.
- **W3C Baggage & OpenTelemetry Propagation:** Emit or parse W3C `baggage` and `traceparent` headers alongside OpenTelemetry spans for deeper end-to-end tracing across Envoy, the companion service, LiteLLM, and Langfuse.
- **External Policy / Project Lookup:** Add an optional cached policy/OPA/database lookup to authorize `project_id` dynamically per user/team when static config is no longer sufficient.
- **Dedicated Audit Log Sink:** Ship companion structured audit events (authentication failures, project denials, and request attribution records) to an append-only audit store (e.g., PostgreSQL, ClickHouse, or Loki) alongside Langfuse traces.
