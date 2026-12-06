// Package proxy implements the streaming reverse-proxy half of the
// litellm-oidc companion (specification FR-5): it forwards prepared requests
// to the LiteLLM upstream, preserving method, path and query string, and
// streams both directions without buffering response bodies.
//
// Streaming properties:
//
//   - The upstream response body is copied chunk-by-chunk and flushed after
//     every read, so SSE (text/event-stream) and chunked responses reach the
//     client event-by-event, never buffered until completion (TC-ROUTE-02).
//   - The upstream request is bound to the inbound request's context, so a
//     client disconnect cancels the upstream request promptly and no
//     goroutines or connections are leaked (TC-ROUTE-05).
//   - There is deliberately NO end-to-end response timeout that would kill
//     long LLM generations: StreamResponseTimeout bounds only the wait for
//     the upstream response headers (stall detection, TC-ROUTE-06). After
//     headers arrive the body streams until completion or disconnect.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultStreamResponseTimeout is used when Options.StreamResponseTimeout is
// zero. It bounds only the wait for upstream response headers.
const DefaultStreamResponseTimeout = 300 * time.Second

// Upstream connection-pool tuning (TC-NFR-01). http.DefaultTransport's
// MaxIdleConnsPerHost of 2 is far too small for a reverse proxy: under load
// every concurrent request beyond two pays a fresh TCP connect + teardown
// (measured 718 TIME_WAIT sockets to the upstream in one 8-worker run).
const (
	// maxIdleConns caps the total idle connection pool across all hosts.
	maxIdleConns = 200
	// maxIdleConnsPerHost keeps the whole steady-state request rate on a
	// small set of warm keep-alive connections to the (single) upstream.
	maxIdleConnsPerHost = 100
	// idleConnTimeout closes idle pooled connections eventually so half-open
	// connections behind NAT/LBs do not accumulate forever. The companion
	// talks to one upstream host; 90s is the classic reverse-proxy value.
	idleConnTimeout = 90 * time.Second
)

// Options configures a Proxy.
type Options struct {
	// BaseURL is the litellm.base_url root; request paths and query
	// strings are appended to it. Required.
	BaseURL string
	// StreamResponseTimeout bounds the wait for the upstream response
	// HEADERS. It does not bound the response body (see package comment).
	// Zero selects DefaultStreamResponseTimeout.
	StreamResponseTimeout time.Duration
	// Logger receives upstream failures; a nil logger disables logging.
	Logger *slog.Logger
}

// Proxy forwards prepared requests to the LiteLLM upstream. It is safe for
// concurrent use.
type Proxy struct {
	target *url.URL
	client *http.Client
	logger *slog.Logger
}

// New builds a Proxy for the given base URL.
func New(opts Options) (*Proxy, error) {
	if opts.BaseURL == "" {
		return nil, errors.New("proxy: base URL is required")
	}
	target, err := url.Parse(opts.BaseURL)
	if err != nil || target.Scheme == "" || target.Host == "" {
		return nil, fmt.Errorf("proxy: base URL %q is not a valid absolute http(s) URL", opts.BaseURL)
	}
	timeout := opts.StreamResponseTimeout
	if timeout <= 0 {
		timeout = DefaultStreamResponseTimeout
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Connection pooling: without this, under load every request beyond two
	// concurrent ones to the same upstream opens a fresh TCP connection and
	// tears it down again (TIME_WAIT storm, TCP+TLS handshake latency on the
	// hot path). All timeouts below are inherited from DefaultTransport
	// (DialContext's 30s, TLSHandshakeTimeout 10s, ExpectContinueTimeout 1s)
	// and are NOT weakened; only the pool sizing differs (see the consts
	// above). ResponseHeaderTimeout is set explicitly further down.
	transport.MaxIdleConns = maxIdleConns
	transport.MaxIdleConnsPerHost = maxIdleConnsPerHost
	transport.IdleConnTimeout = idleConnTimeout
	// Stall detection: if the upstream accepts the connection but never
	// produces response headers, give up after the configured timeout and
	// return 504 instead of hanging the client forever (TC-ROUTE-06).
	transport.ResponseHeaderTimeout = timeout
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Proxy{
		target: target,
		client: &http.Client{
			Transport: transport,
			// A reverse proxy must pass redirects through to its client
			// verbatim, never follow them itself.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		logger: logger,
	}, nil
}

// hopHeaders are HTTP/1.1 hop-by-hop headers that must not be forwarded by
// a proxy (RFC 7230 section 6.1).
var hopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// removeHopHeaders deletes hop-by-hop headers, including any headers named
// in the Connection header itself.
func removeHopHeaders(h http.Header) {
	for _, name := range hopHeaders {
		h.Del(name)
	}
	if tokens := h.Get("Connection"); tokens != "" {
		for _, tok := range strings.Split(tokens, ",") {
			h.Del(strings.TrimSpace(tok))
		}
	}
}

// Forward sends the (already authenticated, stripped, injected) request to
// the upstream and copies the response back to the client.
//
// The caller is responsible for everything before this point: method
// checks, authentication, header stripping/injection and body policy. The
// request body is taken as-is from r.Body (buffered by the body-policy
// phase when applicable, streamed otherwise) with r.ContentLength honored
// exactly, so a mutated JSON body carries an accurate Content-Length
// (TC-BODY-05).
//
// Response-body ownership and connection reuse: Forward takes ownership of
// resp.Body and always closes it (defer), after copyBody has drained it to
// EOF. Draining to EOF before Close is what makes the transport put the
// underlying TCP connection back into its idle pool; closing early, or
// abandoning a body unread, forces the transport to discard (or, for
// unbounded bodies, would leak) the connection. Consequences:
//
//   - Fully-consumed JSON/chunked responses ARE pooled and reused (TC-NFR-01).
//   - Long-lived SSE streams are inherently NOT reusable — the connection is
//     busy until the stream ends, which is expected; once the stream ends the
//     body is at EOF and the connection returns to the pool.
//   - When the CLIENT disconnects mid-stream (copyBody write error), we stop
//     reading on purpose: the inbound request context is canceled, which
//     tears the upstream connection down instead of pooling it (TC-ROUTE-05).
//     Draining an unbounded LLM generation just to salvage one socket would
//     keep burning upstream tokens after the client is gone.
func (p *Proxy) Forward(w http.ResponseWriter, r *http.Request) {
	outReq, err := p.buildOutbound(r)
	if err != nil {
		p.writeGatewayError(w, http.StatusInternalServerError, "build upstream request", err)
		return
	}

	resp, err := p.client.Do(outReq)
	if err != nil {
		// The upstream is unreachable, refused the connection, or stalled
		// past the header timeout. Map to 502/504, log, and keep serving
		// (TC-ROUTE-06); the error never contains request secrets.
		status := http.StatusBadGateway
		if isTimeout(err) {
			status = http.StatusGatewayTimeout
		}
		p.writeGatewayError(w, status, "upstream request failed", err)
		return
	}
	defer resp.Body.Close()

	// Copy response headers (minus hop-by-hop), then stream the body.
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	removeHopHeaders(w.Header())
	w.WriteHeader(resp.StatusCode)
	p.copyBody(w, resp.Body)
}

// buildOutbound constructs the upstream request: same method and context as
// the inbound request (so client disconnects cancel it), path+query joined
// onto the base URL, headers minus hop-by-hop.
func (p *Proxy) buildOutbound(r *http.Request) (*http.Request, error) {
	// Only attach a body when there is one: GET/DELETE without a body must
	// not gain an (empty, chunked) entity.
	var body io.Reader
	if r.Body != nil && r.Body != http.NoBody {
		body = r.Body
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, p.upstreamURL(r).String(), body)
	if err != nil {
		return nil, err
	}
	outReq.Header = r.Header.Clone()
	removeHopHeaders(outReq.Header)
	// Content-Length is controlled by the field, never the (possibly stale,
	// possibly pre-mutation) header map entry.
	outReq.Header.Del("Content-Length")
	if body != nil && r.ContentLength >= 0 {
		outReq.ContentLength = r.ContentLength
	}
	// Host must be the upstream's, not the client's.
	outReq.Host = ""
	return outReq, nil
}

// upstreamURL joins the inbound path and query onto the configured base
// URL without cleaning the path (a proxy must not silently rewrite /a/../b).
func (p *Proxy) upstreamURL(r *http.Request) *url.URL {
	u := *p.target
	u.Path = joinPath(p.target.Path, r.URL.Path)
	if r.URL.RawPath != "" {
		u.RawPath = joinPath(p.target.RawPath, r.URL.RawPath)
	} else {
		u.RawPath = ""
	}
	u.RawQuery = r.URL.RawQuery
	return &u
}

// joinPath concatenates two URL path segments, avoiding double or missing
// slashes, without cleaning dot segments.
func joinPath(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	case strings.HasSuffix(a, "/") && strings.HasPrefix(b, "/"):
		return a + b[1:]
	case !strings.HasSuffix(a, "/") && !strings.HasPrefix(b, "/"):
		return a + "/" + b
	default:
		return a + b
	}
}

// copyBody streams the upstream body to the client, flushing after every
// read so SSE events and chunked data arrive incrementally (TC-ROUTE-02).
// It drains the body to EOF: reaching EOF lets the transport return the
// connection to its idle pool for reuse (TC-NFR-01); the caller closes the
// body afterward. A write error means the client is gone: stop reading on
// purpose — the request context cancellation tears the upstream connection
// down rather than returning it to the pool (TC-ROUTE-05); draining an
// unbounded LLM generation to salvage one socket is not worth it.
func (p *Proxy) copyBody(w http.ResponseWriter, body io.Reader) {
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, readErr := body.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			return // io.EOF or transport error; nothing more to forward
		}
	}
}

// writeGatewayError responds with a JSON error body and logs the underlying
// cause. The log line carries the status and error only — never headers or
// bodies.
func (p *Proxy) writeGatewayError(w http.ResponseWriter, status int, msg string, cause error) {
	p.logger.Error("proxy: "+msg,
		"status", status,
		"error", cause.Error(),
	)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"error":{"type":"upstream_error","message":"upstream request failed"}}`)
}

// isTimeout reports whether err is a deadline/timeout failure (as opposed
// to a connection refusal or reset).
func isTimeout(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded)
}
