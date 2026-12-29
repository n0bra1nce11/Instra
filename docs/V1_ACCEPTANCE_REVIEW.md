# Acceptance review of version 1.0.0

Each line of the definition of done, with its evidence. "Tests" means `make check`
and `make e2e` on the release commit.

| Requirement | State | Evidence |
|---|---|---|
| Shell inspection works for documented syntax; unresolved behaviour is clear | **met with a reservation** | `TestCategories`, `TestResolve`, `TestGolden`, `TestSyntaxErrorKeepsEarlierStatements`. Twelve suspected gaps are listed in [PROGRESS.md](PROGRESS.md) and await a decision by the owner |
| Debian inspection never executes contents; hostile archives stay in limits | met | `TestNothingWrittenOrExecuted`, `TestDecompressionBomb`, `TestMalformed`, system-call trace in [SECURITY_REVIEW.md](SECURITY_REVIEW.md) |
| Snapshots stay in scope; comparison handles incomplete evidence | met | `TestTargets`, `TestSymlinkedDirectoryNotFollowed`, `TestUnavailableIsNotRemoved`, `TestDeniedDirectoryIsUnknown` |
| Evidence classes are distinct; no causation claim | met | `TestNoCausalWording`, `TestFindingKeepsUncertainty` |
| Rules work and are evidence-based | met | `TestDefaultRules`: a match and a near miss for each rule |
| The CLI covers all core functions; the workspace shows real results | met | `scripts/smoke.sh`; `web/e2e/workspace.spec.ts` drives the real executable |
| Authentication and local web controls | met | gate C review; `internal/api`, `internal/auth` |
| Reports export correctly; sensitive data is reviewed | met | `internal/report`; browser test of the preview and download |
| Tests pass; builds succeed; installation is verified | met | the smoke test follows [INSTALLATION.md](INSTALLATION.md); two builds from separate clones had the same checksum |
| Security review and benchmarks are documented | met | [SECURITY_REVIEW.md](SECURITY_REVIEW.md), [BENCHMARKS.md](BENCHMARKS.md) |
| Known limitations are documented; no critical or high finding is open | met for confirmed findings | the unverified ones above are not rated |
| No essential feature relies on simulated data | met | the workspace reads only the API; its empty states say so |

## Not verified

- The CI workflow has never run, because nothing has been pushed.
- Other distributions, Firefox, screen readers and slow disks were not tested.
- No human has reviewed the code.
