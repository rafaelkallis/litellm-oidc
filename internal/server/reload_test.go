package server_test

// Acceptance tests for hot configuration reload (tests.md TC-CFG-01,
// TC-CFG-02) plus reload-robustness extras (concurrent reload + traffic,
// shared OIDC validator across reloads).
//
// SIGHUP is exercised for real: every reload in these tests rewrites the
// config file on disk and delivers an actual
// syscall.Kill(os.Getpid(), syscall.SIGHUP) to this process, which
// config.ReloadOnSIGHUP — started exactly the way cmd/companion/main.go
// starts it — observes through its own signal.Notify channel. A
// package-level sink channel registered with signal.Notify for the
// lifetime of the test binary disarms SIGHUP's default terminate
// disposition before the first test signal is sent, so a signal racing the
// watcher's one-shot handler registration can never kill the test process.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rafaelkallis/litellm-oidc/internal/config"
	"github.com/rafaelkallis/litellm-oidc/internal/testutil"
)

// hupSink receives every SIGHUP delivered to the test process. Registering
// it (once, before any test sends a signal) disables SIGHUP's default
// terminate disposition process-wide, so a signal delivered before the
// watcher's own registration lands is absorbed here instead of killing the
// test binary.
var (
	hupSinkOnce sync.Once
	hupSink     = make(chan os.Signal, 64)
)

// reloadWatcher runs config.ReloadOnSIGHUP against the harness config
// file, wired the same way cmd/companion/main.go wires it: onChange swaps
// a fresh RuntimeConfig snapshot into the server (sharing the validator),
// onError logs at error level and keeps the last good configuration.
type reloadWatcher struct {
	t       *testing.T
	h       *harness
	logs    *testutil.LogCapture
	baseYAM []string // config file content at watcher start

	onErrMu sync.Mutex
	onErrs  []error

	applied chan error
	done    chan struct{}
}

// startReloadWatcher launches the reload loop. Cleanup cancels its context
// and waits for it to exit.
func startReloadWatcher(t *testing.T, h *harness, logs *testutil.LogCapture) *reloadWatcher {
	t.Helper()
	hupSinkOnce.Do(func() {
		signal.Notify(hupSink, syscall.SIGHUP)
	})
	raw, err := os.ReadFile(h.cfgPath)
	if err != nil {
		t.Fatalf("snapshot config file: %v", err)
	}
	logger := slog.New(logs.NewJSONHandler(slog.LevelDebug))
	w := &reloadWatcher{
		t:       t,
		h:       h,
		logs:    logs,
		baseYAM: []string{string(raw)},
		applied: make(chan error, 16), // buffered: sends must never block the loop
		done:    make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(func() {
		cancel()
		<-w.done
	})
	go func() {
		defer close(w.done)
		err := config.ReloadOnSIGHUP(ctx, h.cfgPath,
			func(c *config.Config) {
				// Mirrors main.go's onChange handler.
				h.server.SetConfig(buildRuntimeConfig(c, h.validator))
				w.applied <- nil
			},
			func(err error) {
				// Mirrors main.go's onError handler.
				w.onErrMu.Lock()
				w.onErrs = append(w.onErrs, err)
				w.onErrMu.Unlock()
				logger.Error("configuration reload failed; keeping previous config", "error", err)
				w.applied <- err
			})
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("reload watcher stopped unexpectedly: %v", err)
		}
	}()
	return w
}

// sendSIGHUP delivers a real SIGHUP to this process, retrying on the
// one-shot race: ReloadOnSIGHUP registers its signal handler as its very
// first action, but the first SIGHUP may land before the goroutine is
// scheduled (the package-level sink absorbs it). Retrying is reliable
// because the watcher's registration, once done, persists. Returns the
// reload outcome (nil on success) or an error on timeout.
func (w *reloadWatcher) sendSIGHUP() error {
	for attempt := 0; attempt < 5; attempt++ {
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			return fmt.Errorf("send SIGHUP: %w", err)
		}
		select {
		case err := <-w.applied:
			return err
		case <-time.After(500 * time.Millisecond):
			// Registration race; retry.
		}
	}
	return errors.New("timed out waiting for SIGHUP reload to be applied")
}

// rewriteConfigFile applies mutate to the config file's current content
// and writes it back to the same path.
func rewriteConfigFile(t *testing.T, path string, mutate func(string) string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config file: %v", err)
	}
	newYAML := string(raw)
	if mutate != nil {
		newYAML = mutate(newYAML)
	}
	if err := os.WriteFile(path, []byte(newYAML), 0o600); err != nil {
		t.Fatalf("write config file: %v", err)
	}
}

// reload rewrites the config file (mutate may be nil) and delivers a real
// SIGHUP, blocking until the watcher has applied the reload (nil error)
// or reported its failure (the returned error).
func (w *reloadWatcher) reload(mutate func(string) string) error {
	w.t.Helper()
	rewriteConfigFile(w.t, w.h.cfgPath, mutate)
	return w.sendSIGHUP()
}

// reloadFromBase rewrites the config file from the watcher's start-of-test
// snapshot (mutate applied to it) and delivers a real SIGHUP. Use when the
// file on disk may no longer be valid YAML (e.g. after a malformed reload
// attempt).
func (w *reloadWatcher) reloadFromBase(mutate func(string) string) error {
	w.t.Helper()
	newYAML := w.baseYAM[0]
	if mutate != nil {
		newYAML = mutate(newYAML)
	}
	if err := os.WriteFile(w.h.cfgPath, []byte(newYAML), 0o600); err != nil {
		return fmt.Errorf("write config file: %w", err)
	}
	return w.sendSIGHUP()
}

// replace returns a config mutation replacing the first occurrence of old
// with new. Callers must guarantee old is present (assert once up front
// against the watcher's base snapshot); the mutation itself never fails,
// so it is safe to call from non-test goroutines.
func replace(old, new string) func(string) string {
	return func(y string) string { return strings.Replace(y, old, new, 1) }
}

// mustContain asserts the watcher's base config snapshot contains s.
func (w *reloadWatcher) mustContain(s string) {
	w.t.Helper()
	if !strings.Contains(w.baseYAM[0], s) {
		w.t.Fatalf("config YAML does not contain %q", s)
	}
}

// reloadErrors returns every error the watcher's onError saw so far.
func (w *reloadWatcher) reloadErrors() []error {
	w.onErrMu.Lock()
	defer w.onErrMu.Unlock()
	out := make([]error, len(w.onErrs))
	copy(out, w.onErrs)
	return out
}

// readSSEFrames reads resp's body to EOF, returning each complete "data:"
// frame payload in order. afterFirst, when non-nil, is invoked exactly
// once after the first frame has been received — while the stream is
// still open — so callers can act on a live stream.
func readSSEFrames(t *testing.T, resp *http.Response, afterFirst func()) []string {
	t.Helper()
	var frames []string
	buf := make([]byte, 4096)
	var acc []byte
	firstSeen := false
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			acc = append(acc, buf[:n]...)
			for {
				idx := bytes.Index(acc, []byte("\n\n"))
				if idx < 0 {
					break
				}
				frame := acc[:idx]
				acc = acc[idx+2:]
				if bytes.HasPrefix(frame, []byte("data:")) {
					frames = append(frames, string(frame[len("data:"):]))
				}
			}
			if !firstSeen && len(frames) > 0 {
				firstSeen = true
				if afterFirst != nil {
					afterFirst()
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("read SSE stream: %v", err)
		}
	}
	return frames
}

// projectIDFromMetadata extracts project_id from a recorded upstream
// request's spend-logs metadata header.
func projectIDFromMetadata(t *testing.T, req testutil.RecordedRequest) string {
	t.Helper()
	raw := req.Header.Get("X-Litellm-Spend-Logs-Metadata")
	var md map[string]any
	if err := json.Unmarshal([]byte(raw), &md); err != nil {
		t.Fatalf("upstream metadata header %q is not JSON: %v", raw, err)
	}
	pid, _ := md["project_id"].(string)
	return pid
}

// probeProjectStatus issues one authenticated chat-completions request,
// optionally carrying an x-project-id header, and returns the client-side
// status code. It returns errors instead of failing the test so it is safe
// to call from load-generator goroutines.
func probeProjectStatus(h *harness, project string) (int, error) {
	extra := map[string]string{}
	if project != "" {
		extra["X-Project-Id"] = project
	}
	resp, err := h.authedRequest(http.MethodPost, "/v1/chat/completions", `{"model":"gpt-4o","messages":[]}`, "application/json", extra)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, nil
}

// mustProbe is probeProjectStatus for use on the test goroutine.
func mustProbe(t *testing.T, h *harness, project string) int {
	t.Helper()
	status, err := probeProjectStatus(h, project)
	if err != nil {
		t.Fatalf("probe request: %v", err)
	}
	return status
}

// TC-CFG-01: a SIGHUP-delivered reload while an SSE stream is active must
// not disturb the in-flight stream (the client receives every frame), and
// subsequent requests must use the reloaded configuration
// (default_project_id changed here).
func TestTCCfg01HotReloadDuringActiveStream(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()
	w := startReloadWatcher(t, h, h.logs)
	w.mustContain(`default_project_id: "default-project"`)

	chunks := []string{"alpha", "beta", "gamma"}
	h.litellm.SetResponse(testutil.ResponseBehavior{SSE: chunks, SSETotalDuration: 900 * time.Millisecond})
	defer h.litellm.SetResponse(testutil.ResponseBehavior{})

	resp, err := h.authedRequest(http.MethodPost, "/v1/chat/completions", `{"model":"gpt-4o","stream":true}`, "application/json", nil)
	if err != nil {
		t.Fatalf("streaming request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("streaming request status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type = %q, want text/event-stream", ct)
	}

	frames := readSSEFrames(t, resp, func() {
		// The stream is active: rewrite the config file and deliver a
		// real SIGHUP mid-stream.
		if err := w.reload(replace(
			`default_project_id: "default-project"`,
			`default_project_id: "reloaded-project"`)); err != nil {
			t.Fatalf("mid-stream SIGHUP reload failed: %v", err)
		}
	})

	want := append(append([]string{}, chunks...), "[DONE]")
	if len(frames) != len(want) {
		t.Fatalf("client received %d SSE frames (%v), want %d", len(frames), frames, len(want))
	}
	for i := range want {
		if strings.TrimSpace(frames[i]) != want[i] {
			t.Errorf("SSE frame %d = %q, want %q", i, frames[i], want[i])
		}
	}
	if n := h.litellm.DisconnectedCount(); n != 0 {
		t.Errorf("upstream observed %d client disconnects; the active stream must complete uninterrupted", n)
	}

	// Subsequent requests must use the reloaded configuration.
	h.litellm.SetResponse(testutil.ResponseBehavior{})
	if status := mustProbe(t, h, ""); status != http.StatusOK {
		t.Fatalf("post-reload probe status = %d, want 200", status)
	}
	reqs := h.litellm.WaitForRequests(2, 2*time.Second)
	if len(reqs) < 2 {
		t.Fatalf("upstream received %d requests, want 2", len(reqs))
	}
	if got := projectIDFromMetadata(t, reqs[0]); got != "default-project" {
		t.Errorf("in-flight stream request project_id = %q, want %q (pre-reload config)", got, "default-project")
	}
	if got := projectIDFromMetadata(t, reqs[1]); got != "reloaded-project" {
		t.Errorf("post-reload request project_id = %q, want %q", got, "reloaded-project")
	}
}

// TC-CFG-01 (allowed_projects_by_org variant): a SIGHUP reload that
// tightens the per-org project allowlist takes effect for subsequent
// requests.
func TestTCCfg01HotReloadUpdatesProjectAllowlist(t *testing.T) {
	h := newHarness(t, func(y string) string {
		return strings.Replace(y,
			`  missing_project_policy: "default"`,
			"  missing_project_policy: \"default\"\n  allowed_projects_by_org:\n    org-acme: [\"proj-a\"]",
			1)
	})
	h.waitReady()
	w := startReloadWatcher(t, h, h.logs)
	w.mustContain(`org-acme: ["proj-a"]`)

	// proj-a is allowed under the initial config.
	if status := mustProbe(t, h, "proj-a"); status != http.StatusOK {
		t.Fatalf("proj-a before reload: status = %d, want 200", status)
	}

	// Tighten the allowlist and SIGHUP.
	if err := w.reload(replace(`org-acme: ["proj-a"]`, `org-acme: ["proj-b"]`)); err != nil {
		t.Fatalf("SIGHUP reload failed: %v", err)
	}

	if status := mustProbe(t, h, "proj-a"); status != http.StatusForbidden {
		t.Errorf("proj-a after allowlist reload: status = %d, want 403", status)
	}
	if status := mustProbe(t, h, "proj-b"); status != http.StatusOK {
		t.Errorf("proj-b after allowlist reload: status = %d, want 200", status)
	}
}

// TC-CFG-02: a malformed YAML config delivered via SIGHUP must fail
// safely: the reload error is logged at error level, the last good
// configuration stays active (subsequent requests behave per the old
// config), the process does not crash, and /readyz is unaffected.
func TestTCCfg02InvalidReloadKeepsLastGoodConfig(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()
	w := startReloadWatcher(t, h, h.logs)

	h.litellm.SetResponse(testutil.ResponseBehavior{})

	// Baseline: default project under the last good config.
	if status := mustProbe(t, h, ""); status != http.StatusOK {
		t.Fatalf("baseline probe status = %d, want 200", status)
	}

	// Break the config file and SIGHUP.
	if err := w.reload(func(string) string { return "server: [unclosed" }); err == nil {
		t.Fatal("malformed YAML reload was applied without error; want a reload failure")
	}
	if errs := w.reloadErrors(); len(errs) == 0 {
		t.Error("onError was not invoked for the malformed reload")
	}

	// The error must be logged (structured, at error level).
	var logged *testutil.LogEntry
	deadline := time.Now().Add(2 * time.Second)
	for logged == nil && time.Now().Before(deadline) {
		entries := h.logs.MustEntries(t)
		for i, e := range entries {
			if lvl, _ := e.Field("level"); lvl == "ERROR" {
				if msg, _ := e.Field("msg"); strings.Contains(fmt.Sprint(msg), "reload failed") {
					logged = &entries[i]
					break
				}
			}
		}
		if logged == nil {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if logged == nil {
		t.Fatalf("no ERROR log entry about the failed reload; captured:\n%s", h.logs.String())
	}
	if _, ok := logged.Field("error"); !ok {
		t.Errorf("reload-failure log entry lacks the error field: %v", *logged)
	}

	// Last good configuration is still active: default project unchanged.
	if status := mustProbe(t, h, ""); status != http.StatusOK {
		t.Fatalf("post-failed-reload probe status = %d, want 200", status)
	}
	// Probe 1 = baseline, probe 2 = after the failed reload. Both must
	// have been forwarded with the OLD default project id.
	reqs := h.litellm.WaitForRequests(2, 2*time.Second)
	if len(reqs) < 2 {
		t.Fatalf("upstream received %d requests, want 2", len(reqs))
	}
	for i := range reqs {
		if got := projectIDFromMetadata(t, reqs[i]); got != "default-project" {
			t.Errorf("request %d project_id = %q, want %q (last good config)", i, got, "default-project")
		}
	}

	// The failed reload must not wedge the watcher: after fixing the
	// file, a subsequent SIGHUP reload still applies.
	if err := w.reloadFromBase(replace(
		`default_project_id: "default-project"`,
		`default_project_id: "recovered-project"`)); err != nil {
		t.Fatalf("reload after recovery failed: %v", err)
	}
	if status := mustProbe(t, h, ""); status != http.StatusOK {
		t.Fatalf("post-recovery probe status = %d, want 200", status)
	}
	recs := h.litellm.WaitForRequests(3, 2*time.Second)
	if len(recs) < 3 {
		t.Fatalf("upstream received %d requests, want 3", len(recs))
	}
	if got := projectIDFromMetadata(t, recs[len(recs)-1]); got != "recovered-project" {
		t.Errorf("post-recovery request project_id = %q, want %q", got, "recovered-project")
	}

	// readyz unaffected throughout.
	resp, err := h.srv.Client().Get(h.srv.URL + "/readyz")
	if err != nil {
		t.Fatalf("readyz request: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("readyz after failed reload: status = %d, want 200", resp.StatusCode)
	}
}

// Extra: concurrent reload traffic. Requests are issued continuously while
// the config file is rewritten and SIGHUP-delivered many times; every
// response must be a well-formed outcome of SOME configuration snapshot
// (never a crash, 5xx, or truncated stream). Run under -race.
func TestReloadConcurrentTrafficIsRaceSafe(t *testing.T) {
	h := newHarness(t, func(y string) string {
		return strings.Replace(y,
			`  missing_project_policy: "default"`,
			"  missing_project_policy: \"default\"\n  allowed_projects_by_org:\n    org-acme: [\"proj-a\"]",
			1)
	})
	h.waitReady()
	w := startReloadWatcher(t, h, h.logs)
	w.mustContain(`org-acme: ["proj-a"]`)

	h.litellm.SetResponse(testutil.ResponseBehavior{})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, 32)

	// Load generators: alternating project headers, some with no header.
	// 200 and 403 are both valid outcomes depending on which snapshot
	// served the request; anything else is not.
	projects := []string{"", "proj-a", "proj-b"}
	for _, project := range projects {
		wg.Add(1)
		go func(project string) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				status, err := probeProjectStatus(h, project)
				if err != nil {
					errCh <- fmt.Errorf("project %q request: %w", project, err)
					return
				}
				if status != http.StatusOK && status != http.StatusForbidden {
					errCh <- fmt.Errorf("project %q request: unexpected status %d", project, status)
					return
				}
			}
		}(project)
	}

	// Reload churner: flips the allowlist back and forth with real
	// SIGHUPs. Self-terminates after 8 rounds.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for round := 0; round < 8; round++ {
			var err error
			if round%2 == 0 {
				err = w.reloadFromBase(replace(`org-acme: ["proj-a"]`, `org-acme: ["proj-b"]`))
			} else {
				err = w.reloadFromBase(replace(`org-acme: ["proj-b"]`, `org-acme: ["proj-a"]`))
			}
			if err != nil {
				errCh <- fmt.Errorf("reload round %d: %w", round, err)
				return
			}
		}
	}()

	// Give the churner time to run several rounds, then stop the load
	// generators. wg.Wait also covers the churner (it self-terminates).
	time.Sleep(3 * time.Second)
	close(stop)
	wg.Wait()

	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

// Extra (documented behavior): OIDC/JWKS settings are NOT hot-reloaded —
// the validator is created once at startup and shared across all reloads
// (the reload surface is the mapping/policy/header knobs). A reload whose
// file changes oidc.* values must therefore neither disturb nor replace
// the running validator: tokens issued by the original issuer keep
// validating, and the reload still succeeds.
func TestReloadKeepsSharedOIDCValidator(t *testing.T) {
	h := newHarness(t, nil)
	h.waitReady()
	w := startReloadWatcher(t, h, h.logs)
	w.mustContain(fmt.Sprintf("audiences: [%q]", testAud))

	// Reload with the oidc audience in the file changed, while tokens are
	// still minted for the original audience. The validator built at
	// startup (old audience) must survive the reload untouched.
	if err := w.reload(replace(
		fmt.Sprintf("audiences: [%q]", testAud),
		fmt.Sprintf("audiences: [%q]", "some-other-audience"))); err != nil {
		t.Fatalf("reload touching oidc section failed: %v", err)
	}

	if !h.validator.Ready() {
		t.Fatal("validator not ready after reload; the shared validator must be untouched by reloads")
	}
	if status := mustProbe(t, h, ""); status != http.StatusOK {
		t.Fatalf("request after oidc-touching reload: status = %d, want 200 (validator must keep validating tokens minted for the startup audience)", status)
	}
}
