package server

import (
	"net/http"
)

// serveHealth implements /healthz (liveness: process is up — always 200)
// and /readyz (readiness: config loaded AND the OIDC validator's initial
// JWKS load succeeded — 200 or 503, TC-OBS-02).
func (s *Server) serveHealth(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case s.opts.HealthzPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	case s.opts.ReadyzPath:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		cfg := s.cfg.Load()
		ready := cfg != nil && cfg.Validator != nil && cfg.Validator.Ready()
		w.Header().Set("Content-Type", "application/json")
		if ready {
			_, _ = w.Write([]byte(`{"status":"ready"}`))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"not ready"}`))
	}
}
