# filter-spec.jq — reduce a LiteLLM OpenAPI spec to the companion's consumed
# surface. Usage: jq -S -f filter-spec.jq new-openapi.json
# See docs/upstream-tracking.md for the full rationale.
#
# Consumed surface (paths kept):
#   /v1/chat/completions, /v1/messages (+sub-resources), /v1/responses
#   (+sub-resources), /v1/embeddings, /v1/models (+sub-resources), and
#   /v1/files (+sub-resources).
# Kept alongside the paths: every #/components/schemas/* reachable from the
# kept operations via $ref (transitive closure), and
# components/securitySchemes. FastAPI's 422 HTTPValidationError /
# ValidationError entries are dropped: they only appear when a request has
# typed query/path parameters, so their presence or absence is diff noise.
# Per-operation keys outside the HTTP method set (FastAPI metadata) are
# dropped too. Output is deterministic: `jq -S` sorts all keys.
def pathmatch: test("^/v1/(chat/completions|messages|responses|embeddings|models|files)(/|$)");
def collectrefs: [.. | objects | .["$ref"]? | select(. != null)] | unique;
def opkeys: "^(get|put|post|delete|options|head|patch|trace)$";
def opsonly: to_entries | map(select(.key | test(opkeys))) | from_entries;
def refnames:
  map(select(test("^#/components/schemas/")))
  | map(capture("#/components/schemas/(?<n>.+)").n);
. as $root
| ($root.paths
   | to_entries
   | map(select(.key | pathmatch)
         | .value |= opsonly)
   | from_entries) as $p
| def walk($seen):
    ($seen | map(select(test("^#/components/schemas/"))) | refnames | unique) as $names
    | ([$names[] as $n | $root.components.schemas[$n]] | collectrefs
       | map(select(test("^#/")))) as $new
    | ($seen + $new | unique) as $all
    | if ($all | length) == ($seen | length) then $all else walk($all) end;
  ({"p": $p} | collectrefs | map(select(test("^#/"))) | walk(.)) as $refs
| {
    openapi: $root.openapi,
    info: $root.info,
    servers: $root.servers,
    paths: $p,
    components: {
      schemas: ($refs | refnames as $names
        | $root.components.schemas
        | with_entries(select(.key as $k | $names | index($k)))),
      securitySchemes: $root.components.securitySchemes
    }
  }
| if ($root.servers | not) then del(.servers) else . end
