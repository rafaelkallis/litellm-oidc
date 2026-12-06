package oidc

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// keyCache holds the currently published JWKS signing keys in memory. It
// refreshes itself in the background at Options.JWKSRefreshInterval, and
// callers can force an on-demand refresh (unknown kid) that is coalesced
// via singleflight and throttled by a minimum cooldown.
//
// A failed refresh never evicts previously loaded keys: the cache keeps the
// last successfully fetched set until a fetch succeeds again.
type keyCache struct {
	fetcher *jwksFetcher
	logger  *slog.Logger

	refreshInterval time.Duration
	minCooldown     time.Duration

	mu    sync.RWMutex
	keys  map[string]*Key
	ready bool

	// lastAttempt is the completion time of the last refresh attempt,
	// successful or not. The cooldown measures time between ATTEMPTS, so a
	// failed fetch also arms the storm guard (an issuer outage must not turn
	// every rejected request into a JWKS fetch). Guarded by refreshMu; it is
	// written only while holding refreshMu, and read under refreshMu
	// (cooldown checks) — never touched from the fast key-lookup path, which
	// only takes mu.RLock.
	refreshMu   sync.Mutex
	lastAttempt time.Time

	ctx context.Context

	group singleflight.Group

	stopOnce sync.Once
	done     chan struct{}
}

// newKeyCache builds a cache and immediately attempts an initial load in
// the background (the constructor does not block on the network).
func newKeyCache(ctx context.Context, fetcher *jwksFetcher, o Options, logger *slog.Logger) *keyCache {
	c := &keyCache{
		fetcher:         fetcher,
		logger:          logger,
		refreshInterval: o.JWKSRefreshInterval,
		minCooldown:     o.JWKSMinRefreshCooldown,
		done:            make(chan struct{}),
		ctx:             ctx,
	}
	if logger == nil {
		c.logger = slog.Default()
	}
	go c.initialLoad(ctx)
	go c.refreshLoop(ctx)
	return c
}

// failureRetryDelay is how soon a FAILED refresh is retried (bounded by the
// configured refresh interval): without it, an issuer outage that outlasts a
// fetch would delay recovery by a full JWKSRefreshInterval (15m in
// production) — the companion would reject valid tokens for minutes after
// the issuer comes back.
const failureRetryDelay = 5 * time.Second

// initialLoad performs the first JWKS fetch. Until it succeeds the cache is
// not Ready. A failed first load is retried promptly (at failureRetryDelay,
// bounded by the refresh interval) so the cache becomes Ready shortly after
// the issuer returns, not at the next periodic tick.
func (c *keyCache) initialLoad(ctx context.Context) {
	for {
		_, err := c.refresh(ctx, false)
		if err == nil {
			return
		}
		if errors.Is(err, context.Canceled) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(c.refreshInterval, failureRetryDelay)):
		}
	}
}

// refreshLoop refreshes periodically until ctx is done. Failures are logged
// and never wipe cached keys; a failed tick is followed by a short retry
// (failureRetryDelay, bounded by the refresh interval) so recovery from an
// issuer outage is not hostage to the full refresh interval.
func (c *keyCache) refreshLoop(ctx context.Context) {
	timer := time.NewTimer(c.refreshInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			c.stopOnce.Do(func() { close(c.done) })
			return
		case <-timer.C:
			_, err := c.refresh(ctx, false)
			delay := c.refreshInterval
			if err != nil {
				delay = min(c.refreshInterval, failureRetryDelay)
			}
			timer.Reset(delay)
		}
	}
}

// refresh fetches the current key set and installs it on success. When
// enforceCooldown is true the fetch is skipped if any refresh attempt
// (successful or failed) happened within the last minCooldown — the storm
// guard covers failures too, so an unreachable issuer does not turn every
// rejected request into a fetch attempt (TC-AUTH-11). It returns the fresh
// keys on success, or nil plus the error.
func (c *keyCache) refresh(ctx context.Context, enforceCooldown bool) (map[string]*Key, error) {
	c.refreshMu.Lock()
	if enforceCooldown && !c.lastAttempt.IsZero() && time.Since(c.lastAttempt) < c.minCooldown {
		c.refreshMu.Unlock()
		return nil, errCooldown
	}
	c.refreshMu.Unlock()

	keys, err := c.fetcher.fetch(ctx)

	c.refreshMu.Lock()
	c.lastAttempt = time.Now()
	c.refreshMu.Unlock()

	if err != nil {
		if !errors.Is(err, context.Canceled) {
			c.logger.Error("oidc: jwks refresh failed; keeping previously cached keys", "error", err)
		}
		return nil, err
	}

	c.mu.Lock()
	c.keys = keys
	c.ready = true
	c.mu.Unlock()
	return keys, nil
}

// errCooldown is returned by refresh when the cooldown was still active; it
// is internal and never surfaces from ParseAndValidate.
var errCooldown = errors.New("oidc: jwks refresh cooldown active")

// refreshOnDemand forces a JWKS refresh for an unknown kid, coalescing
// concurrent callers through singleflight and throttling by the minimum
// cooldown (TC-AUTH-11). Concurrent callers within one refresh share the
// result; callers inside the cooldown get the current (stale) key set with
// no network call.
func (c *keyCache) refreshOnDemand() (map[string]*Key, error) {
	v, err, _ := c.group.Do("jwks", func() (any, error) {
		keys, err := c.refresh(c.refreshCtx(), true)
		if errors.Is(err, errCooldown) {
			// Cooldown active: serve the cached set; the caller decides
			// whether it is usable (it will not be, for the unknown kid —
			// the token is then rejected with ErrInvalidSignature).
			return c.snapshot(), nil
		}
		if err != nil {
			return nil, err
		}
		return keys, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(map[string]*Key), nil
}

// refreshCtx returns the context the cache was constructed with (kept
// package-lifetime for background refreshes and on-demand fetches).
func (c *keyCache) refreshCtx() context.Context { return c.ctx }

// snapshot returns a copy of the current key set (nil when nothing is
// cached).
func (c *keyCache) snapshot() map[string]*Key {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.keys == nil {
		return nil
	}
	out := make(map[string]*Key, len(c.keys))
	for kid, k := range c.keys {
		out[kid] = k
	}
	return out
}

// lookup returns the key with the given kid from the cache.
func (c *keyCache) lookup(kid string) (*Key, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	k, ok := c.keys[kid]
	return k, ok
}

// Ready reports whether an initial JWKS fetch has succeeded (readiness
// signal for /readyz, TC-AUTH-12 / TC-OBS-02).
func (c *keyCache) Ready() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ready
}

// Close stops the background refresh loop (safe to call multiple times).
func (c *keyCache) Close() {
	c.stopOnce.Do(func() { close(c.done) })
}
