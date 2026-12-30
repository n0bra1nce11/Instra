# Security review of version 1.0.0

Date: 2026-12-29. Scope: the whole repository on branch `feat/v1`.

**Result:** no critical or high finding is known to be open. Twelve suspected
analyser weaknesses from review gate A are **not verified and not fixed**; see
[PROGRESS.md](PROGRESS.md). They can make a prediction wrong or missing. One of
them could leave a secret from an unusual `curl` or `wget` option unredacted.

## How it was reviewed

- Tests written against the threat model, listed below.
- Independent reviews by separate AI agents that did not write the code: gate A
  (analysis), gate B (snapshots, comparison, reports), gate C (server and
  workspace) and a final review of the whole branch. They reported 20, 20, 16 and
  13 findings. Apart from the twelve above, every
  finding was fixed with a regression test. No human security expert has
  reviewed Instra.
- Fuzzing, `govulncheck`, `npm audit` and a system-call trace.

## Threats and evidence

| Threat | Evidence | Remaining risk |
|---|---|---|
| T1 artifact is executed | `TestCanaryNotExecuted`, `TestNothingWrittenOrExecuted`, `TestImportBoundaries`; trace below | parser defects |
| T2 hidden behaviour | `TestResolve`, `TestCategories`; unresolved code is evidence and a finding | **high by nature** |
| T3 deep nesting | `TestHostileInputIsBounded`, `TestStringNestingLimit`, `FuzzAnalyze` | unknown grammar; memory use of crafted scripts (held finding 10) |
| T4 malformed package | `TestMalformed`, `TestExtraMembers`, `FuzzInspect`, `FuzzControl`; `TestPanicEndsOnlyTheJob` | decoder defects |
| T5 archive traversal | `TestUnsafeEntriesReported`, `TestNothingWrittenOrExecuted` | none known |
| T6 decompression bomb | `TestDecompressionBomb`, `TestDictionaryLimit`, `TestLimits` | processor time up to the limit |
| T7 artifact changes while read | `TestChangedDuringRead` | restored size and times |
| T8 symlink race | `TestDirectorySwappedForSymlink`, `TestSymlinkedDirectoryNotFollowed`, `TestOpenDirRefusesSymlinks` | changes after reading |
| T9 FIFOs and devices | `TestFIFODoesNotBlockAndOddNamesSurvive`, `TestOpenFileRefusesSpecialFiles` | none known |
| T10 sensitive files | `TestSensitivePathsProtected`, `TestSettingsCannotWeakenExclusions`, `TestRedactFurtherFormats`, `TestSecretInDirectoryNameStaysPrivate`, `TestPermissions` | redaction is best effort; the database keeps raw names of roots, exclusions and unread directories |
| T11 hostile names | `TestHostileFilenameSafeInTerminal`, `TestReportHostileInputHTML`, `TestReportHostileInputMarkdown`, `TestHostileNamesAreData`, browser tests | unusual renderers |
| T12 other websites | `TestHostAndOrigin`, `TestSecurityHeaders` | browser defects |
| T13 other local users | `TestEveryDataRouteRequiresSession`, `TestBothSecretsNeeded`, `TestTokenSingleUseUnderConcurrency`, `TestExchangeRateLimit` | processes of the same user |
| T14 exhaustion through requests | `TestBodyLimits`, `TestSlowUploadTimesOut`, `TestStalledBodyOfRefusedRequestEnds`, `TestJobCancelAndLimit` | a local user can still open many connections for some seconds |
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

| Fuzz test | Executions before the reviews | Executions on the final code |
|---|---:|---:|
| FuzzAnalyze | 866,812 | 107,161 |
| FuzzInspect | about 1,200,000 | 720,444 |
| FuzzControl | about 544,000 | 34,559 |
| FuzzLoad | not recorded | 601,166 |
| FuzzRedact | did not exist | 193,481 in two runs |

No run crashed. The final runs lasted 12 to 25 seconds each. That is short: use
`FUZZTIME=10m make fuzz` before a release that changes a parser.
