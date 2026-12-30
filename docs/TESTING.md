# Testing

`make check` runs formatting, `go vet`, all Go tests, the race detector and the
frontend checks in parallel. Go tests always run with `-count=1`: a cached result
once hid a failing test (audit finding A-05). `TestPipelineCannotHideFailures`
keeps caching, build tags, skipped tests and CI settings from doing so again. `make e2e` runs Playwright against a disposable
instance. Both use only `testdata/` and temporary directories.

| Area | Where | Notes |
|---|---|---|
| Shell analysis | `internal/analyzer` | golden file, hostile inputs, `FuzzAnalyze`; `TestAudit` and `remediation_test.go` hold the regression tests of the audit |
| Packages | `internal/packages` | fixtures are built in memory by `debtest`; `FuzzInspect`, `FuzzControl` |
| Snapshots | `internal/snapshot`, `internal/platform` | temporary trees and a fixture host; symlink swaps are forced with hooks |
| Comparison, correlation | `internal/diff`, `internal/correlation` | unavailable data must never become "removed" |
| Rules | `internal/rules` | each default rule has a match and a near miss |
| Storage | `internal/storage` | limits, rollback, two processes |
| Commands | `internal/cli` | run through `Execute` with a fixture host |
| Reports | `internal/report` | hostile text in HTML and Markdown |
| Redaction | `internal/sanitize` | `FuzzRedact` compares the fast path with the plain one |
| Configuration and rules | `internal/config`, `internal/rules` | `FuzzLoad` for rule files |
| Server | `internal/api`, `internal/auth` | sessions, limits, stalled requests, job failures |
| Workspace | `web/src/**/*.test.tsx`, `web/e2e` | component tests; the real executable in Chromium, with axe |
| Boundaries | `internal/archtest` | import rules; no shell interpreter, one subprocess package |

Update the analyser's golden file only after reading the difference:
`go test ./internal/analyzer -run TestGolden -update`.

Slower checks, not part of `make check`:

- `make fuzz` runs every fuzz test; `FUZZTIME=10m` makes it longer.
- `make bench` measures `bin/instra`; see [BENCHMARKS.md](BENCHMARKS.md).
- `make audit` runs `govulncheck` and `npm audit`. It needs the network.
- `make smoke` tests the archive built by `make release`.
- `go test -tags hostread ./internal/platform` reads package, service and socket
  lists of this computer and stores nothing.
