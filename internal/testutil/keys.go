// Package testutil provides test infrastructure for litellm-oidc-companion:
// deterministic RSA key generation, JWT minting, and mock OIDC / LiteLLM
// HTTP servers. It is intended for tests but is build-tag-free and importable
// by any package in the module.
package testutil

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"sync"
)

// RSAKeyPair is an RSA-2048 keypair with an associated key ID (kid), suitable
// for signing JWTs and exposing the public half as a JWK in a JWKS document.
type RSAKeyPair struct {
	PrivateKey *rsa.PrivateKey
	PublicKey  *rsa.PublicKey
	KID        string
}

// NewRSAKeyPair generates a random RSA-2048 keypair with a random kid.
func NewRSAKeyPair() (*RSAKeyPair, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("testutil: generate RSA key: %w", err)
	}
	kid, err := randomKID()
	if err != nil {
		return nil, fmt.Errorf("testutil: generate kid: %w", err)
	}
	return &RSAKeyPair{PrivateKey: key, PublicKey: &key.PublicKey, KID: kid}, nil
}

// MustNewRSAKeyPair is NewRSAKeyPair but panics on error. Intended for tests
// only.
func MustNewRSAKeyPair() *RSAKeyPair {
	kp, err := NewRSAKeyPair()
	if err != nil {
		panic(err)
	}
	return kp
}

// NewDeterministicRSAKeyPair generates an RSA-2048 keypair derived
// deterministically from seed, so repeated calls with the same seed produce
// the same key. Useful for reproducible test fixtures. The kid is derived
// from the seed too.
func NewDeterministicRSAKeyPair(seed string) (*RSAKeyPair, error) {
	key, err := rsa.GenerateKey(newSeedReader(seed), 2048)
	if err != nil {
		return nil, fmt.Errorf("testutil: generate deterministic RSA key: %w", err)
	}
	sum := sha256.Sum256([]byte("litellm-oidc-kid:" + seed))
	kid := base64.RawURLEncoding.EncodeToString(sum[:16])
	return &RSAKeyPair{PrivateKey: key, PublicKey: &key.PublicKey, KID: kid}, nil
}

// MustNewDeterministicRSAKeyPair is NewDeterministicRSAKeyPair but panics on
// error. Intended for tests only.
func MustNewDeterministicRSAKeyPair(seed string) *RSAKeyPair {
	kp, err := NewDeterministicRSAKeyPair(seed)
	if err != nil {
		panic(err)
	}
	return kp
}

// JWK returns the public key as a JSON Web Key (RFC 7517) with the standard
// RSA parameters: kty, use, alg, kid, n (modulus) and e (exponent), all
// base64url-encoded without padding.
func (k *RSAKeyPair) JWK() map[string]any {
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": k.KID,
		"n":   base64RawURL(bigIntBytes(k.PublicKey.N)),
		"e":   base64RawURL(bigIntBytes(big.NewInt(int64(k.PublicKey.E)))),
	}
}

// JWKS returns a complete JSON Web Key Set document containing this key's
// JWK, ready to be marshalled to JSON by a JWKS endpoint.
func (k *RSAKeyPair) JWKS() map[string]any {
	return map[string]any{"keys": []any{k.JWK()}}
}

// PublicDER returns the DER-encoded PKIX public key, handy for tests that
// parse keys with x509 rather than JWK.
func (k *RSAKeyPair) PublicDER() ([]byte, error) {
	return x509.MarshalPKIXPublicKey(k.PublicKey)
}

// base64RawURL encodes b using unpadded base64url. The most significant zero
// byte of a big-endian integer encoding is stripped first, per RFC 7515/7518
// (values use the minimum number of octets).
func base64RawURL(b []byte) string {
	if len(b) > 0 && b[0] == 0x00 {
		b = b[1:]
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// bigIntBytes returns the big-endian byte representation of n.
func bigIntBytes(n *big.Int) []byte {
	if n == nil || n.Sign() == 0 {
		return []byte{0}
	}
	return n.Bytes()
}

// base64RawURLDecode decodes unpadded base64url, accepting both padded and
// unpadded input. Exposed to tests via the package (lowercase on purpose:
// it is an internal detail, used by the self-test keyfunc).
func base64RawURLDecode(s string) ([]byte, error) {
	if i := strings.IndexByte(s, '='); i >= 0 {
		s = s[:i]
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("testutil: decode base64url: %w", err)
	}
	return b, nil
}

func randomKID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// KeySet is a mutable, concurrency-safe set of keys keyed by kid, used by
// MockOIDCServer to serve a JWKS and simulate key rotation.
type KeySet struct {
	mu   sync.RWMutex
	keys map[string]*RSAKeyPair
}

// NewKeySet returns an empty KeySet.
func NewKeySet() *KeySet {
	return &KeySet{keys: make(map[string]*RSAKeyPair)}
}

// NewKeySetWith returns a KeySet pre-populated with the given keys.
func NewKeySetWith(keys ...*RSAKeyPair) *KeySet {
	ks := NewKeySet()
	for _, k := range keys {
		ks.AddKey(k)
	}
	return ks
}

// AddKey registers a key under its kid, replacing any key with the same kid.
func (ks *KeySet) AddKey(k *RSAKeyPair) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.keys[k.KID] = k
}

// RemoveKey drops the key with the given kid. It reports whether a key was
// removed.
func (ks *KeySet) RemoveKey(kid string) bool {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if _, ok := ks.keys[kid]; !ok {
		return false
	}
	delete(ks.keys, kid)
	return true
}

// Rotate atomically removes the key with oldKID (if present) and registers
// newKey, simulating an upstream key rotation. Returns the removed key, if
// any.
func (ks *KeySet) Rotate(oldKID string, newKey *RSAKeyPair) (removed *RSAKeyPair, ok bool) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	removed, ok = ks.keys[oldKID]
	delete(ks.keys, oldKID)
	ks.keys[newKey.KID] = newKey
	return removed, ok
}

// Lookup returns the key registered under kid.
func (ks *KeySet) Lookup(kid string) (*RSAKeyPair, bool) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	k, ok := ks.keys[kid]
	return k, ok
}

// All returns a snapshot of all registered keys. Order is not guaranteed.
func (ks *KeySet) All() []*RSAKeyPair {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	out := make([]*RSAKeyPair, 0, len(ks.keys))
	for _, k := range ks.keys {
		out = append(out, k)
	}
	return out
}

// JWKS marshals the set into a JWKS document shape ({"keys":[...]}).
func (ks *KeySet) JWKS() map[string]any {
	keys := ks.All()
	docs := make([]any, 0, len(keys))
	for _, k := range keys {
		docs = append(docs, k.JWK())
	}
	return map[string]any{"keys": docs}
}

// ContainsKID reports whether a key with the given kid is registered.
func (ks *KeySet) ContainsKID(kid string) bool {
	_, ok := ks.Lookup(kid)
	return ok
}

// seedReader is a deterministic io.Reader that produces a pseudo-random byte
// stream derived from a seed string (SHA-256 in counter mode). It lets
// rsa.GenerateKey produce reproducible keys.
type seedReader struct {
	state [32]byte
	buf   [sha256.Size]byte
	off   int
}

func newSeedReader(seed string) *seedReader {
	s := &seedReader{}
	s.state = sha256.Sum256([]byte("litellm-oidc-testkey:" + seed))
	s.off = sha256.Size // force refill on first read
	return s
}

func (s *seedReader) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		if s.off >= sha256.Size {
			s.buf = sha256.Sum256(s.state[:])
			// advance the state so successive blocks differ
			s.state = sha256.Sum256(s.state[:])
			s.off = 0
		}
		c := copy(p[n:], s.buf[s.off:])
		s.off += c
		n += c
	}
	return n, nil
}
