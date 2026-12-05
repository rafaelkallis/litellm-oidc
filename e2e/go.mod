// The e2e helper programs (mockoidc, mocklitellm, loadgen) form their own
// module: they intentionally have no dependency on the companion's internal
// packages, and their only third-party need is the JWT library used for
// RS256 minting. Keeping a separate go.mod avoids pinning the companion
// module's dependency graph to e2e-only tooling while still letting
// `go build ./...` (and the docker builds) type-check everything.
module github.com/rafaelkallis/litellm-oidc/e2e

go 1.26.0

require github.com/golang-jwt/jwt/v5 v5.4.0
