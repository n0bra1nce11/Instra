# Progress

Updated 2026-12-30.

| Task | State | Evidence |
|---|---|---|
| 1 Repository, instructions, build | done | `make check` |
| 2 Evidence model, sanitising | done | unit and fuzz tests |
| 3 Configuration, logging, storage | done | includes two-process and size-limit tests |
| 4–5 Shell analysis | done | `rewritten during remediation; `FuzzAnalyze` |
| 6 Debian packages | done | `FuzzInspect` 1.2 M executions, no crash; fixtures cross-checked with `dpkg-deb` |
| 7 Inspection commands | done | `internal/cli` |
| 8–9 Snapshots | done | includes a read-only run on the development host |
| 10 Comparison | done | 200,000 items a side with bounded heap |
| 11 Correlation | done | |
| 12 Rules | done | 25 rules, each with a match and a near miss |
| 13 Comparison command, reports, doctor | done | |
| Review gate B | done | all 20 findings fixed with regression tests |
| Review gate A | done | the findings that were held are fixed; see remediation |
| 14 Local server | done | sessions, host and origin checks, jobs, uploads |
| 15 API | done | `docs/API.md` |
| 16–18 Web workspace | done | ten pages, 68 component and page tests |
| 19 Browser tests | done | 12 Playwright tests, axe in both themes, widths 360, 768 and 1440 |
| Review gate C | done | 16 findings (none critical, 5 important), all fixed; regression tests in `internal/api/gatec_test.go` and `web/src/pages/pages.test.tsx` |
| 20 Benchmarks | done | `docs/BENCHMARKS.md`; package inspection became five times faster |
| 21 Security and dependency review | done | `docs/SECURITY_REVIEW.md` |
| 22 Packaging and acceptance | done | reproducible archive, smoke test, `docs/V1_ACCEPTANCE_REVIEW.md` |
| Final review | done | 13 findings (none critical, 1 important), all fixed; tests in `internal/{api,cli}/final_test.go`, `app_test.go`, `report_test.go`, `auth_test.go` and `pages.test.tsx` |
| Independent audit | done | NO-GO for `179188a`: 17 findings, [INDEPENDENT_AUDIT.md](INDEPENDENT_AUDIT.md) |
| Remediation | done | all 17 fixed, [REMEDIATION_REVIEW.md](REMEDIATION_REVIEW.md) |
| Fresh reviews | done | 35 findings: 34 fixed, 1 low accepted |

Earlier entries said "`make check` passes" for commit `179188a`. It did not: the result
came from the test cache. All checks now run uncached.

What remains is listed in REMEDIATION_REVIEW.md under "Remaining limits".
