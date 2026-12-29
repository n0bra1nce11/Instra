# Testing

`make check` runs formatting, `go vet`, all Go tests, the race detector and the
frontend checks in parallel. `make e2e` runs Playwright against a disposable
instance. Both use only `testdata/` and temporary directories.

| Area | Where | Notes |
|---|---|---|
| Shell analysis | `internal/analyzer` | golden file, hostile inputs, `FuzzAnalyze` |
| Packages | `internal/packages` | fixtures are built in memory by `debtest`; `FuzzInspect`, `FuzzControl` |
| Snapshots | `internal/snapshot`, `internal/platform` | temporary trees and a fixture host; symlink swaps are forced with hooks |
| Comparison, correlation | `internal/diff`, `internal/correlation` | unavailable data must never become "removed" |
| Rules | `internal/rules` | each default rule has a match and a near miss |
| Storage | `internal/storage` | limits, rollback, two processes |
| Commands | `internal/cli` | run through `Execute` with a fixture host |
| Reports | `internal/report` | hostile text in HTML and Markdown |
| Boundaries | `internal/archtest` | import rules; no shell interpreter, one subprocess package |

Update the analyser's golden file only after reading the difference:
`go test ./internal/analyzer -run TestGolden -update`.
