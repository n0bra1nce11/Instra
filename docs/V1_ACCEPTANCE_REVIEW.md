# Acceptance review of version 1.0.0

Each line of the definition of done, with its evidence. "Tests" means `make check`
and `make e2e` on the release commit.

| Requirement | State | Evidence |
|---|---|---|
| Shell inspection works for documented syntax; unresolved behaviour is clear | met | `TestAudit`, `TestNothingIsSilent`, `TestCoverage`, `TestCategories`, `TestGolden`; the output says how much was understood |
| Debian inspection never executes contents; hostile archives stay in limits | met | `TestNothingWrittenOrExecuted`, `TestDecompressionBomb`, `TestMalformed`, system-call trace in [SECURITY_REVIEW.md](SECURITY_REVIEW.md) |
| Snapshots stay in scope; comparison handles incomplete evidence | met | `TestTargets`, `TestSymlinkedDirectoryNotFollowed`, `TestUnavailableIsNotRemoved`, `TestDeniedDirectoryIsUnknown` |
| Evidence classes are distinct; no causation claim | met | `TestNoCausalWording`, `TestFindingKeepsUncertainty` |
| Rules work and are evidence-based | met | `TestDefaultRules`: a match and a near miss for each rule |
| The CLI covers all core functions; the workspace shows real results | met | `scripts/smoke.sh`; `web/e2e/workspace.spec.ts` drives the real executable |
| Authentication and local web controls | met | gate C review; `internal/api`, `internal/auth` |
| Reports export correctly; sensitive data is reviewed | met | `internal/report`; browser test of the preview and download |
| Tests pass; builds succeed; installation is verified | met | the smoke test follows [INSTALLATION.md](INSTALLATION.md); two builds from separate clones with empty caches had the same checksum |
| Security review and benchmarks are documented | met | [SECURITY_REVIEW.md](SECURITY_REVIEW.md), [BENCHMARKS.md](BENCHMARKS.md) |
| Known limitations are documented; no critical or high finding is open | met | [REMEDIATION_REVIEW.md](REMEDIATION_REVIEW.md) |
| No essential feature relies on simulated data | met | the workspace reads only the API; its empty states say so |

## Release gate

| Condition | State |
|---|---|
| All 17 audit findings fixed and tested | met |
| All analyser findings of review gate A fixed | met; they are A-01 to A-04 and A-06 to A-16 |
| Fresh review without open critical or high findings | met. The analyser was checked in five rounds; the last, at `141411a`, found nothing critical or high. No analyser code changed after it |
| Complete uncached checks, browser tests, audits | met |
| GitHub Actions on the branch and on `main` | required before the tag; the release workflow repeats the checks and refuses a commit that is not on `main` |

**Recommendation: GO**, once GitHub Actions passes on `main`.

## Not verified

- Firefox, screen readers, slow disks, and distributions other than Kali and Ubuntu 24.04.
- No human has reviewed the code.
