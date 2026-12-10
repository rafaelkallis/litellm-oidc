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
// The signing key is persisted to MOCKOIDC_KEY_FILE (default
// /keys/mockoidc-signing-key.pem, a compose named volume) on first start and
// reloaded on every subsequent start. Persisting the MATERIAL is what makes
// container restarts deterministic: rsa.GenerateKey cannot be seeded
// reproducibly (crypto/internal/randutil.MaybeReadByte consumes an extra
// random byte with 50% probability), so regenerating on each start used to
// publish fresh material under the same kid and make the companion's cached
// key stale (loadgen 401s after the stage-3 mockoidc restart).
//
// The kid is derived from the persisted public key, so kid and material
// change together: a new key file always gets a new kid (unknown-kid refresh
// on the companion) and an unchanged file always keeps the same kid.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func main() {
	addr := envOr("MOCKOIDC_ADDR", ":9091")
	keyFile := envOr("MOCKOIDC_KEY_FILE", "/keys/mockoidc-signing-key.pem")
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

	key, err := loadOrCreateKey(keyFile)
	if err != nil {
		log.Fatalf("mockoidc: load signing key: %v", err)
	}
	kid, err := deriveKID(key)
	if err != nil {
		log.Fatalf("mockoidc: derive kid: %v", err)
	}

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

// loadOrCreateKey loads the PEM-encoded RSA private key at path, or generates
// a fresh RSA-2048 key and persists it there (0600, atomic rename) on first
// start. Persisting the material is the only way to keep it stable across
// restarts: rsa.GenerateKey draws from crypto/rand and cannot be seeded.
func loadOrCreateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		return parsePrivateKey(data)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate RSA key: %w", err)
	}
	block := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create key dir: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, pem.EncodeToMemory(block), 0o600); err != nil {
		return nil, fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("persist %s: %w", path, err)
	}
	return key, nil
}

func parsePrivateKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PKCS#8 key is %T, want *rsa.PrivateKey", parsed)
		}
		return key, nil
	default:
		return nil, fmt.Errorf("unsupported PEM block %q", block.Type)
	}
}

// deriveKID fingerprints the public key (SHA-256 of its PKIX DER, first 16
// bytes, base64url). Deriving the kid from the material keeps the two in
// lockstep: the same persisted key always advertises the same kid, and a
// different key can never masquerade under an old kid.
func deriveKID(key *rsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:16]), nil
}
