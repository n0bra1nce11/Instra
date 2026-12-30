# Security review of version 1.0.0

Date: 2026-12-30. Scope: the whole repository on branch `feat/v1`.

**Result:** no critical or high finding is known to be open. An audit found 6 high
findings in an earlier build, and later review rounds found 10 more. All are fixed;
see [REMEDIATION_REVIEW.md](REMEDIATION_REVIEW.md), which also lists what remains.

## How it was reviewed

- Tests written against the threat model, listed below.
- Reviews by separate AI agents that did not write the code, during development (69
  findings) and after the audit (35, including one found while testing).
- An [audit](INDEPENDENT_AUDIT.md) by the AI session that wrote Instra: 17 findings.
- Fuzzing, `govulncheck`, `npm audit` and a system-call trace.
- **No human security expert has reviewed Instra.**

## Threats and evidence

| Threat | Evidence | Remaining risk |
|---|---|---|
| T1 artifact is executed | `TestCanaryNotExecuted`, `TestNothingWrittenOrExecuted`, `TestImportBoundaries`; trace below | parser defects |
| T2 hidden behaviour | `TestAudit`, `TestNothingIsSilent`, `TestTreesOverSystemDirectories`; unresolved code is evidence and a finding | **high by nature** |
| T3 deep nesting | `TestHostileInputIsBounded`, `TestStringNestingLimit`, `TestBudgets`, `TestNestedFindMemory`, `FuzzAnalyze` | limits are checked by Instra, not by the kernel |
| T4 malformed package | `TestMalformed`, `TestExtraMembers`, `FuzzInspect`, `FuzzControl`; `TestPanicEndsOnlyTheJob` | decoder defects |
| T5 archive traversal | `TestUnsafeEntriesReported`, `TestNothingWrittenOrExecuted` | none known |
| T6 decompression bomb | `TestDecompressionBomb`, `TestDictionaryLimit`, `TestLimits` | processor time up to the limit |
| T7 artifact changes while read | `TestChangedDuringRead` | restored size and times |
| T8 symlink race | `TestDirectorySwappedForSymlink`, `TestSymlinkedDirectoryNotFollowed`, `TestOpenDirRefusesSymlinks` | changes after reading |
| T9 FIFOs and devices | `TestFIFODoesNotBlockAndOddNamesSurvive`, `TestOpenFileRefusesSpecialFiles` | none known |
| T10 sensitive files | `TestCredentials`, `TestCredentialForms`, `TestCredentialsNeverLeaveTheAnalyser`, `TestSensitivePathsProtected`, `TestSettingsCannotWeakenExclusions`, `TestRedactFurtherFormats`, `TestSecretInDirectoryNameStaysPrivate`, `TestPermissions` | redaction is best effort; the database keeps raw names of roots, exclusions and unread directories |
| T11 hostile names | `TestHostileFilenameSafeInTerminal`, `TestReportHostileInputHTML`, `TestReportHostileInputMarkdown`, `TestHostileNamesAreData`, browser tests | unusual renderers |
| T12 other websites | `TestHostAndOrigin`, `TestSecurityHeaders` | browser defects |
| T13 other local users | `TestEveryDataRouteRequiresSession`, `TestBothSecretsNeeded`, `TestTokenSingleUseUnderConcurrency`, `TestExchangeRateLimit` | processes of the same user |
| T14 exhaustion through requests | `TestBodyLimits`, `TestSlowUploadTimesOut`, `TestStalledBodyOfRefusedRequestEnds`, `TestJobCancelAndLimit`, `TestWorkIsBounded`, `TestStuckJobDoesNotBlockShutdown` | a local user can still open many connections for some seconds |
| T15 hostile rules | `TestInvalidRules`, `FuzzLoad` | misleading text |
| T16 database damage | `TestCorruptDatabaseReported`, `TestMigrateRollsBackAndBacksUp`, `TestStateDirRefusals` | disk failure, edits by the same user |
| T17 subprocess | `TestRunBounded`, `TestSafeRuntimeDir`, `TestImportBoundaries` | a compromised host |
| T18 dependencies | pinned versions, both audits clean, CI actions pinned by commit | undisclosed compromise |
| T19 misleading conclusions | `TestNoSafetyClaims`, `TestNoCausalWording`, `TestUnavailableIsNotRemoved`, `TestFindingKeepsUncertainty` | readers can trust results too much |
| T20 reports reveal the host | `TestHostIdentityOmittedByDefault`, `TestNamesInsidePathsAreRemoved` | paths can identify projects |
| T21 artifact steers a snapshot | `TestAuthorizeTargets`, `TestPreviewDoesNotTouchFiles` | the user can approve a harmful path |
| T22 false "removed" claims | `TestDeniedDirectoryIsUnknown`, `TestTruncatedCoverageBlocksAbsence`, `TestUnstableIsUnknown` | a change that restores all metadata |
| T23 full storage | `TestDatabaseLimitAndDeleteAtLimit`, `TestJournalBounded` | a disk filled by others |

## System-call trace

`strace -f` of `instra inspect` with the script and package fixtures, filtered for
process creation, sockets and connections: the only `execve` was the start of
Instra itself, and there was no socket. The only file it opened for writing with
a normal path was its own database.

## Audits and fuzzing

`govulncheck` 1.11.0: no vulnerabilities. `npm audit`: 0 vulnerabilities.

Each fuzz test ran for 15 minutes:

| Fuzz test | Executions | Commit |
|---|---:|---|
| FuzzAnalyze | 7,983,692 | `141411a` |
| FuzzRedact | 218,989 | `141411a` |
| FuzzInspect | 13,237,103 | `33206e0` |
| FuzzControl | 6,029,971 | `33206e0` |
| FuzzLoad | 2,949,401 | `33206e0` |

No run crashed or hung. Between the two commits, the package and rule parsers did not
change. `FuzzRedact` is slow because it compares each result with a version that has no
shortcuts. The fuzz tests look for crashes, broken limits and differences in redaction,
not for wrong predictions.
