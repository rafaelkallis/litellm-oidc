// Command mockoidc is a standalone OIDC provider mock for the e2e compose
// environment (plain net/http, stdlib only — the in-process httptest twin
// lives in internal/testutil).
//
// Endpoints:
//
//	GET /.well-known/openid-configuration   discovery document (issuer + jwks_uri)
//	GET /jwks.json                          JWKS for the signing key
//	POST /token | GET /token                mint + sign a JWT with query params
//	                                        or a JSON body: sub, org_id, teams
//	                                        (comma-separated), azp, aud, iss,
//	                                        kid, ttl (Go duration, default 15m)
//	GET /_health                            liveness
//
// The keypair kid is derived deterministically from MOCKOIDC_SEED (default
// "e2e"), so the JWKS advertises the same kid across container restarts.
// The key MATERIAL is NOT reproducible: rsa.GenerateKey deliberately does
// not guarantee determinism w.r.t. a given random stream
// (crypto/internal/randutil.MaybeReadByte consumes an extra reader byte with
// 50% probability), so a restart regenerates the key under the stable kid.
// That is exactly the same-kid/re-provisioned-key scenario the e2e outage
// stages exercise — do not "fix" it back to deterministic material.
package main

import (
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func main() {
	addr := envOr("MOCKOIDC_ADDR", ":9091")
	seed := envOr("MOCKOIDC_SEED", "e2e")
	external := envOr("MOCKOIDC_EXTERNAL_URL", "http://localhost:9091")
	audience := envOr("MOCKOIDC_AUDIENCE", "litellm-gateway")

	// Distroless has no shell, so the compose healthcheck runs this binary
	// with -probe as the check itself. It performs an in-process loopback
	// request against /_health on addr and exits 0/1 accordingly — no
	// second listener is started.
	probe := false
	for _, a := range os.Args[1:] {
		if a == "-probe" {
			probe = true
		}
	}
	if probe {
		os.Exit(probeHealth(addr))
	}

	key, err := deterministicKey(seed)
	if err != nil {
		log.Fatalf("mockoidc: derive key: %v", err)
	}
	kid := deriveKID(seed)

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", discovery(external, kid))
	mux.HandleFunc("/jwks.json", jwks(key, kid))
	mux.HandleFunc("/token", token(key, kid, external, audience))
	mux.HandleFunc("/_health", health)

	log.Printf("mockoidc listening on %s (external %s, kid %s)", addr, external, kid)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("mockoidc: %v", err)
	}
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// probeHealth GETs http://127.0.0.1:<addr-port>/_health and exits 0 when it
// answers 200. Used by the compose healthcheck (CMD /mockoidc -probe).
func probeHealth(addr string) int {
	host := strings.TrimPrefix(addr, ":")
	// TrimPrefix only strips a leading colon; a full "host:port" addr keeps
	// its port as-is.
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[i+1:]
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + host + "/_health")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mockoidc probe: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "mockoidc probe: status %d\n", resp.StatusCode)
		return 1
	}
	return 0
}

func health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func discovery(external, kid string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                external,
			"jwks_uri":                              external + "/jwks.json",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}
}

func jwks(key *rsa.PrivateKey, kid string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk(key, kid)}})
	}
}

// token mints and signs a JWT per the query string (or a JSON POST body with
// the same fields). All fields are optional; sub defaults to "e2e-user".
func token(key *rsa.PrivateKey, kid, issuer, defaultAud string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		params := r.URL.Query()
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			if err != nil {
				http.Error(w, "read body", http.StatusBadRequest)
				return
			}
			if len(body) > 0 {
				extra := map[string]any{}
				if err := json.Unmarshal(body, &extra); err != nil {
					http.Error(w, "invalid JSON body", http.StatusBadRequest)
					return
				}
				for k, v := range extra {
					switch t := v.(type) {
					case string:
						params[k] = []string{t}
					case []any:
						if len(t) > 0 {
							if s, ok := t[0].(string); ok {
								params[k] = []string{s}
							}
						}
					}
				}
			}
		}

		now := time.Now()
		ttl := 15 * time.Minute
		if v := params.Get("ttl"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				http.Error(w, "invalid ttl", http.StatusBadRequest)
				return
			}
			ttl = d
		}
		issuedAt := now
		if v := params.Get("iat_offset"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				http.Error(w, "invalid iat_offset", http.StatusBadRequest)
				return
			}
			issuedAt = now.Add(d)
		}

		claims := jwt.MapClaims{
			"iat": issuedAt.Unix(),
			"exp": issuedAt.Add(ttl).Unix(),
			"nbf": issuedAt.Add(-time.Second).Unix(),
		}
		setIf(params, claims, "iss", issuer)
		setIf(params, claims, "aud", defaultAud)
		setIf(params, claims, "sub", "e2e-user")
		for _, claim := range []string{"org_id", "email", "azp", "client_id", "client"} {
			setIf(params, claims, claim, "")
		}
		if teams := params.Get("teams"); teams != "" {
			claims["teams"] = strings.Split(teams, ",")
		}

		// The kid header is mandatory: the companion's JWKS cache keys
		// lookups by kid, and an unknown kid fails signature verification.
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = kid
		signed, err := tok.SignedString(key)
		if err != nil {
			http.Error(w, "sign token", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": signed,
			"token_type":   "Bearer",
			"expires_in":   int(ttl.Seconds()),
			"kid":          kid,
		})
	}
}

func setIf(params map[string][]string, claims jwt.MapClaims, claim, def string) {
	var v string
	if vals, ok := params[claim]; ok && len(vals) > 0 {
		v = vals[0]
	}
	if v == "" {
		if def == "" {
			return
		}
		v = def
	}
	claims[claim] = v
}

func jwk(key *rsa.PrivateKey, kid string) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n":   base64RawURL(key.PublicKey.N),
		"e":   base64RawURL(big.NewInt(int64(key.PublicKey.E))),
	}
}

func base64RawURL(n *big.Int) string {
	b := n.Bytes()
	if len(b) > 0 && b[0] == 0x00 {
		b = b[1:]
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// deterministicKey seeds an RSA-2048 keypair from seed (SHA-256 in counter
// mode feeding rsa.GenerateKey). The seed fixes the random stream, but
// rsa.GenerateKey is NOT deterministic w.r.t. its reader (the stdlib
// intentionally reads an extra byte with 50% probability), so each process
// start yields fresh key material under the same deterministic kid.
func deterministicKey(seed string) (*rsa.PrivateKey, error) {
	state := sha256.Sum256([]byte("litellm-oidc-e2e-key:" + seed))
	buf := make([]byte, 0, 1024)
	for len(buf) < 1024 {
		state = sha256.Sum256(state[:])
		buf = append(buf, state[:]...)
	}
	// rsa.GenerateKey drains the reader lazily; a fixed-size stream is fine.
	r := &counterReader{buf: buf}
	return rsa.GenerateKey(r, 2048)
}

func deriveKID(seed string) string {
	sum := sha256.Sum256([]byte("litellm-oidc-e2e-kid:" + seed))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

type counterReader struct {
	buf []byte
	off int
}

func (r *counterReader) Read(p []byte) (int, error) {
	if r.off >= len(r.buf) {
		return 0, io.EOF
	}
	n := copy(p, r.buf[r.off:])
	r.off += n
	return n, nil
}
