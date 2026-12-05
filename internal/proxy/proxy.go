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
// A write error means the client is gone: stop reading, let the request
// context cancellation tear the upstream connection down (TC-ROUTE-05).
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
