# Progress

Updated 2026-12-29. Branch `feat/v1`; local commits only.

| Task | State | Evidence |
|---|---|---|
| 1 Repository, instructions, build | done | `make check` |
| 2 Evidence model, sanitising | done | unit and fuzz tests |
| 3 Configuration, logging, storage | done | includes two-process and size-limit tests |
| 4–5 Shell analysis | done | `FuzzAnalyze` 866,812 executions, no crash |
| 6 Debian packages | done | `FuzzInspect` 1.2 M executions, no crash; fixtures cross-checked with `dpkg-deb` |
| 7 Inspection commands | done | `internal/cli` |
| 8–9 Snapshots | done | includes a read-only run on the development host |
| 10 Comparison | done | 200,000 items a side with bounded heap |
| 11 Correlation | done | |
| 12 Rules | done | 25 rules, each with a match and a near miss |
| 13 Comparison command, reports, doctor | done | |
| Review gate B | done | all 20 findings fixed with regression tests |
| Review gate A | partly done | findings 1, 4, 6, 11, 12, 18, 19 and 20 fixed; analyser findings held, see below |
| 14 Local server | done | sessions, host and origin checks, jobs, uploads |
| 15 API | done | `docs/API.md` |
| 16–18 Web workspace | done | ten pages, 66 component and page tests |
| 19 Browser tests | done | 12 Playwright tests, axe in both themes, widths 360, 768 and 1440 |
| Review gate C | done | 16 findings (none critical, 5 important), all fixed; regression tests in `internal/api/gatec_test.go` and `web/src/pages/pages.test.tsx` |
| 20 Benchmarks | done | `docs/BENCHMARKS.md`; package inspection became five times faster |
| 21 Security and dependency review | done | `docs/SECURITY_REVIEW.md` |
| 22 Packaging and acceptance | done | reproducible archive, smoke test, `docs/V1_ACCEPTANCE_REVIEW.md` |
| Final review | done | 13 findings (none critical, 1 important), all fixed; tests in `internal/{api,cli}/final_test.go`, `app_test.go`, `report_test.go`, `auth_test.go` and `pages.test.tsx` |

## Held: analyser findings of review gate A

The reviewer found these by reading only. The permission system twice refused its
test that fed sample shell text to the analyser, so they are neither reproduced
nor fixed. **The owner must decide whether those inputs may be run as tests.**

| No. | Suspected problem |
|---|---|
| 2, 3 | A shell that reads its script from `-`, `/dev/stdin`, `<` or `su` input is not reported as running it |
| 5 | Values of unlisted curl and wget options are reported as addresses, possibly unredacted |
| 7 | `adduser` and `useradd` options are mistaken for the account name |
| 8, 9 | `xargs -I` and unresolved option variables give wrong targets marked explicit |
| 10 | A small script can use a lot of memory, or the whole time limit |
| 13 | Some commands leave no evidence |
| 14, 16 | The working directory, `chroot`, `find -L` or `HOME` can be misjudged |
| 15 | `invoke-rc.d NAME stop` is reported as enabling a service |
| 17 | Copying a unit into a directory without a trailing slash is not a service registration |
