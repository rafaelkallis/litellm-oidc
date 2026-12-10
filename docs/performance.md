# Performance budget (TC-NFR-01)

`tests.md` TC-NFR-01 requires the companion to add less than 5 ms at p99
and to keep container RSS below 30 MiB while serving 100+ RPS against a
fast mock upstream. This document records how that budget is measured and
the most recent verified measurements.

## How the budget is measured

Stage 4 of `e2e/run.sh` runs two loadgen passes against the compose stack
(`e2e/docker-compose.e2e.yml`, config `e2e/config.e2e.yaml` — including its
`jwks_refresh_interval: "15m"` production-default setting):

- **Run A (baseline)**: `e2e/loadgen` hits `mocklitellm` directly, without
  the companion in the path.
- **Run B (companion)**: the same load hits `litellm-oidc`, which proxies
  to `mocklitellm`.

Both runs use the same arguments: `--rps 160 --workers 8 --duration 25s
--warmup 3s` against the fast JSON chat-completions endpoint, with a
token minted for the load phase. Stage 4 also smoke-tests the authenticated
path first, so a 401 cannot masquerade as proxy overhead.

The overhead is the companion p99 minus the baseline p99. Container RSS is
read with `docker stats --no-stream` from the companion container. Stage 4
prints the two verdicts directly:

- `BUDGET overhead-p99<5ms`: PASS when the p99 delta is below 5 ms.
- `BUDGET rss<30MiB`: PASS when RSS is below 30 MiB.

Artifacts (`load-baseline.json`, `load-companion.json`, `overhead.txt`,
`companion-rss.txt`) land in `e2e/report/`, which is gitignored.

## Latest verified measurements — 2026-12-10

Conditions: 160 RPS, 8 workers, 25 s per pass, `e2e/config.e2e.yaml`
(`jwks_refresh_interval: "15m"`). Both runs also completed the full e2e
suite green (31/31 checks).

| Run | Baseline p99 | Companion p99 | Overhead p99 | Companion RSS | Verdict |
| --- | --- | --- | --- | --- | --- |
| 1 | 1.746 ms | 5.831 ms | +4.09 ms | 17.30 MiB | PASS (overhead and RSS) |
| 2 | 1.696 ms | 5.463 ms | +3.77 ms | 8.38 MiB | PASS (overhead and RSS) |

## Earlier measurements

After the transport-pool fix, a local run measured +3.75 ms p99 overhead
and 8.84 MiB RSS — also inside budget.

Before that fix, the same 160 RPS / 8 worker workload failed the budget
with +6.2 to +7.4 ms p99 overhead, consistent across repeated runs. The
cause was companion-to-upstream connection churn: the proxy used a
`http.DefaultTransport` clone with `MaxIdleConnsPerHost=2`, so requests
beyond two concurrent workers paid a fresh TCP connect/close each time,
producing ~718 `TIME_WAIT` sockets during a run. Tuning the upstream
transport to `MaxIdleConnsPerHost=100` (`internal/proxy/proxy.go`, pinned
by `TestTransportTuning`) removed the churn and brought the overhead back
inside budget.

## Risk and CI coverage

The +4.09 ms result leaves only ~0.9 ms of headroom against the 5 ms
budget. Noisy or slower CI runners can shift p99 enough to cross the
threshold, so a failing loadgen job should be treated as a signal to
re-measure on a quiet runner before assuming a regression.

Where it runs:

- Push to `main` (`validate.yml` e2e job): full sweep including the
  stage-4 loadgen budget check.
- Pull requests (`validate.yml`): `--skip-loadgen`, to keep the job
  bounded (~10 min).
- `upstream-watch.yml`: `--skip-loadgen` — the weekly watch is an
  upstream-compatibility gate, not a perf-regression gate.

## Superseded local artifact

`e2e/report/final-report.txt` is a stale local file from the pre-fix runs
and still prints a FAIL verdict. It is untracked and gitignored, and it is
superseded by this document and by the current `e2e/report/overhead.txt`
produced by stage 4. Do not treat `final-report.txt` as current evidence.
