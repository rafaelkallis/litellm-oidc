# Upstream LiteLLM tracking

litellm-oidc sits in front of the LiteLLM Proxy and consumes a fixed slice
of its HTTP surface. LiteLLM releases weekly (stable builds land on
Tuesdays); this system watches those releases, verifies the companion still
works against the new spec and image, and either opens a bump PR or files
an issue — it never merges and never auto-promotes.

## What runs, when

`.github/workflows/upstream-watch.yml` runs on a weekly schedule
(`0 7 * * 3` UTC — Wednesday 07:00, after Tuesday's stable release) and via
`workflow_dispatch` with an optional `litellm_version` input (e.g.
`1.113.0`) for manual runs. Steps:

1. Detect the latest stable release via `gh api repos/BerriAI/litellm/releases`
   (prerelease filtered out, tag matched against `^v?1\.[0-9]+\.[0-9]+$`;
   LiteLLM publishes both bare and `v`-prefixed tags). Compare with
   `.openapi-baseline-version` (the only pin file; a single line like
   `1.112.2`). No new version: clean no-op.
2. Start a disposable `ghcr.io/berriai/litellm:<ver>` container, wait for
   `/health/liveliness`, and fetch `/openapi.json`.
3. Filter both the new spec and the committed
   `.openapi-baseline.json` down to the companion's consumed surface
   (`docs/filter-spec.jq`, see below).
4. `oasdiff breaking --fail-on ERR` baseline-vs-new, plus
   `oasdiff changelog --format text` for the report.
5. Header-contract probe (`e2e/hdrprobe/`): table-driven checks that each
   `x-litellm-*` header (end-user-id, spend-logs-metadata, tags, trace-id,
   customer-id) reaches the mock upstream intact and untrusted values are
   stripped.
6. Full e2e (`e2e/run.sh`) against the new version: the compose pin is
   overridable via `LITELLM_IMAGE_TAG` (see "Pin strategy").
7. Route the outcome:
   - e2e green + no breaking diff + no action-required release-notes hits
     ("Breaking Changes", "Action required", `x-litellm-*` header changes)
     → PR bumping `.openapi-baseline-version`, `.openapi-baseline.json` and
     the e2e compose pin (`chore: track litellm <ver>`).
   - Anything else → issue with the oasdiff report, release-notes excerpt
     and e2e log link.

## Consumed surface and the baseline

The companion consumes: `/v1/chat/completions`, `/v1/messages`
(+ `/v1/messages/count_tokens`), `/v1/responses` (+ sub-resources),
`/v1/embeddings`, `/v1/models` (+ `/v1/models/{model_id}`), and
`/v1/files` (+ sub-resources). Passthrough routes we consume: none today;
if the companion starts proxying one, add it to `pathmatch` in
`docs/filter-spec.jq` and re-baseline.

`docs/filter-spec.jq` reduces the full spec (about 2.3 MB, 808 paths) to
those paths, every schema reachable from them via `$ref` (transitive
closure), and `components/securitySchemes`. FastAPI's 422
`HTTPValidationError` / `ValidationError` entries and non-method
per-operation metadata are dropped as diff noise. The filter is idempotent
(filtering a filtered spec yields identical output) and deterministic
(`jq -S` sorts all keys).

## Regenerating the baseline

A human re-baselines after a legitimate upstream change (the diff is
accepted on review; the companion is updated if needed):

```sh
# 1. Start a throwaway upstream at the new version (adjust tag).
docker run --rm -d --name litellm-spec -p 127.0.0.1:4010:4000 \
  -e LITELLM_MASTER_KEY=sk-baseline \
  ghcr.io/berriai/litellm:1.113.0 --config /dev/null   # see note

# LiteLLM rejects an empty config; mount a minimal one instead:
#   printf 'model_list:\n  - model_name: dummy\n    litellm_params:\n      model: openai/gpt-4o\n      api_key: os.environ/OPENAI_API_KEY\n' > /tmp/config.yaml
#   ... -v /tmp/config.yaml:/app/config.yaml:ro ... --config /app/config.yaml

# 2. Wait for /health/liveliness, then fetch and filter.
curl -s http://127.0.0.1:4010/openapi.json > /tmp/new-openapi.json
docker rm -f litellm-spec
jq -S -f docs/filter-spec.jq /tmp/new-openapi.json > .openapi-baseline.json

# 3. Sanity-check: filtering again must be a no-op, and the self-diff clean.
jq -S -f docs/filter-spec.jq .openapi-baseline.json | cmp - .openapi-baseline.json
oasdiff breaking --fail-on ERR .openapi-baseline.json .openapi-baseline.json

# 4. Update the pin.
echo 1.113.0 > .openapi-baseline-version
```

The workflow's spec-fetch step does the same thing, so a
`workflow_dispatch` run doubles as a dry-run of the re-baseline.

## Pin strategy

The e2e compose file (`e2e/docker-compose.e2e.yml`) pins the real LiteLLM
image used when `LITELLM_IMAGE_TAG` is set — exact version **and** manifest
digest, e.g. `ghcr.io/berriai/litellm:1.112.2@sha256:3c608333...` (index
digest from `docker buildx imagetools inspect ghcr.io/berriai/litellm:1.112.2`).
The default pin is the tracked stable; the bump PR updates version and
digest together. Digests are never invented: they come from the registry at
bump time.

## Support target

We track the weekly stable track, not LTS: LiteLLM cuts stable weekly on
Tuesdays, and the LTS pilot (1.108) ends Dec 31 2026. The weekly cadence
means the watch job finds a new version almost every week; the e2e + oasdiff
gate keeps a bad release from being merged silently.
