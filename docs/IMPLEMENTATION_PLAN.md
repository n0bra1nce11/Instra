# Instra V1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build and package Instra V1: static inspection, read-only snapshots, comparison, assessment and reports through a CLI and a local web workspace.

**Architecture:** A Go modular monolith. Analysis packages produce shared `evidence.Evidence`; `internal/app` composes them; Cobra and net/http are thin transports over it.

**Tech Stack:** Go 1.27, Cobra, mvdan.cc/sh/v3, modernc SQLite, React 19, TypeScript 6.0, Vite 8, Tailwind 4, Vitest 4, Playwright.

**Spec:** [ARCHITECTURE.md](ARCHITECTURE.md) and [THREAT_MODEL.md](THREAT_MODEL.md). Requirements: [PRD.md](PRD.md). `§` refers to ARCHITECTURE.md; "mission §" refers to the same-numbered PRD section.

## Global Constraints

- Never execute, source, fetch or extract to disk anything from an inspected artifact.
- The only production subprocess is `/usr/bin/systemctl` with fixed arguments.
- Never describe software as safe, certified or free from vulnerabilities; no overall score.
- Unavailable evidence is never reported as removed, absent or unchanged.
- Every comparison output carries the causation statement (§9).
- Evidence is redacted before it is stored, logged or exported.
- State directory 0700; state and report files 0600.
- `CGO_ENABLED=0` for release builds. Node 20.19+; exact npm versions with a lockfile.
- Tests use `testdata/` and `t.TempDir()` only. They never read real home directories or change host state.
- Every task ends with `make check` passing and a commit. Nothing is pushed.

## Status of this plan

This is the plan as it was approved. The work is done, but not every test kept
the name given here: 57 of the names below do not exist as written, because the
cases were merged into other tests or renamed. Do not cite a test from this file;
[SECURITY_REVIEW.md](SECURITY_REVIEW.md) names tests that exist. The audit's
findings and their fixes are in [REMEDIATION_REVIEW.md](REMEDIATION_REVIEW.md).

## Review Focus

1. A script containing 1 MiB of `(`, `$(`, `{ ` or `if ` — a reported limit or syntax error, never a crash (Task 4).
2. A package listing `/bin/x` on a merged-`/usr` system — correlates with `/usr/bin/x` (Task 11).
3. A directory readable in the first snapshot and denied in the second — unknown, not "removed" (Task 10).
4. Filenames with newlines, escape sequences or invalid UTF-8 — listed, stored, compared and exported losslessly but displayed safely (Tasks 2, 8, 13).
5. Ctrl-C or a closed browser during a snapshot — prompt stop, no half-written records, still usable afterwards (Tasks 9, 14, 15).

## Method for every task

- [ ] Write the named tests and run them; confirm they fail for the expected reason.
- [ ] Implement the interfaces listed.
- [ ] Meet the approved amendments (ARCHITECTURE §17) that name this task.
- [ ] Run the task's tests, then `make check`; fix failures at the cause.
- [ ] Update affected docs and PROGRESS.md; commit with the message given.

---

## Milestone 1 — Foundation

### Task 1: Repository, instructions and build

**Files:** `go.mod`, `Makefile`, `.gitignore`, `LICENSE`, `CLAUDE.md`, `AGENTS.md`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `HANDOVER.md`, `docs/{DECISIONS,PROGRESS,TESTING,EVIDENCE_SCHEMA,ROADMAP}.md`, `.github/workflows/ci.yml`, `cmd/instra/main.go`, `internal/cli/root.go`, `internal/archtest/archtest_test.go`

**Produces:** `cli.Execute(ctx, args []string, stdin io.Reader, stdout, stderr io.Writer) int`; `make check` runs format, vet, Go tests, race tests, and frontend lint, types and unit tests as parallel targets.

- `TestVersionCommand`: `instra version --json` returns version, commit and Go version; exit 0.
- `TestUnknownCommandExit2`.
- `TestImportBoundaries`: enforces §3, and that `mvdan.cc/sh/v3/interp`, `mvdan.cc/sh/v3/expand` and, outside `internal/platform`, `os/exec` are not imported.

Commit: `build: establish Instra application foundation`

### Task 2: Evidence model and sanitising

**Files:** `internal/evidence/{evidence,id}.go`, `internal/sanitize/{terminal,redact,markdown}.go`, tests

**Produces:** §4 types; `evidence.AssignIDs([]Evidence)`; `Evidence.Validate() error`; `sanitize.Terminal(string) string`; `sanitize.Redact(string) string`; `sanitize.Markdown(string) string`; `sanitize.EncodePath([]byte) string`, `DecodePath(string) ([]byte, error)`.

- `TestIDsStableAndDistinct`: same input gives the same IDs; exact duplicates get different ones.
- `TestTerminalRemovesControls`: ESC, CR, C1 and U+202E become visible escapes.
- `TestRedact`: URL userinfo, `Authorization:`, `--password x`, `API_KEY=x`, `?token=x`, private-key block; plain `PATH=/usr/bin` is unchanged.
- `TestPathRoundTrip`: newline, backslash and invalid UTF-8 survive.

Commit: `feat: add evidence model and output sanitising`

### Task 3: Configuration, logging and storage

**Files:** `internal/config/config.go`, `internal/storage/{db,migrate,assessments,snapshots,retention}.go`, `internal/storage/migrations/0001_initial.sql`, tests

**Produces:** `config.Load(path string) (Config, error)`; `storage.Open(ctx, dir string, Limits) (*Store, error)`; `Store.SaveAssessment`, `Assessment`, `ListAssessments(ctx, Page)`, `DeleteAssessment`; `Store.BeginSnapshot(ctx, SnapshotMeta) (*SnapshotWriter, error)` with `Put`, `Commit`, `Abort`; `Store.Items(ctx, id, component) iter.Seq2[Item, error]`; `Store.Prune(ctx, Policy, dryRun bool)`.

- `TestStateDirRefusals`: symlink, group-writable and foreign-owned (injected stat) directories.
- `TestPermissions`: directory 0700; database, WAL and backup 0600.
- `TestMigrateRollsBackOnFailure`, `TestNewerSchemaRefused`, `TestBackupBeforeMigration`.
- `TestAbortLeavesNoRows`; `TestDeleteReferencedSnapshotRefused`; `TestDatabaseLimitBlocksWrites`; `TestDeleteWorksAtLimit`; `TestBackupRestores`; `TestTwoProcessesReadAndWrite`; `TestJournalBounded`.
- `TestHostileNamesAreData`: `'; DROP TABLE assessments;--` round-trips.
- `TestConfigRejectsUnknownKeysAndNonLoopback`.

Commit: `feat: add configuration and protected SQLite storage`

---

## Milestone 2 — Static inspection

### Task 4: Shell parsing and word resolution

**Files:** `internal/analyzer/{analyzer,dialect,resolve,limits}.go`, `testdata/scripts/`, tests

**Produces:** `analyzer.Analyze(ctx, name string, src []byte, Options) (Result, error)`; `Result{Dialect, Syntax SyntaxStatus, Evidence []evidence.Evidence, Truncated bool, Limitations []string}`.

- `TestDialect`: sh, dash, bash, `env bash`, none, and python (unsupported).
- `TestResolve`: literal, single and double quotes, single assignment -> inferred; reassigned, conditional, `$(...)`, `$1` -> unresolved.
- `TestWorkingDirectory`: literal top-level `cd /opt/app; cp x bin/` -> inferred `/opt/app/bin/`; conditional or dynamic `cd`, or none -> unknown base.
- `TestSyntaxErrorKeepsEarlierStatements`: evidence before the error remains; UNKNOWN has the error line.
- `TestNestingBombs`: each pattern in Review Focus 1, in a child test process; exits normally within 10 s. Measure stack; if above 256 MiB, lower the limit or add a depth gate, and record the figure in DECISIONS.md.
- `FuzzAnalyze`: no panic. `TestCanaryNotExecuted`: a fixture that would create a file creates none.

Commit: `feat: parse shell scripts and resolve words safely`

### Task 5: Shell operation classification

**Files:** `internal/analyzer/{classify,wrappers,redirects,commands}.go`, golden files, tests

**Produces:** all §5 categories from `Analyze`.

- `TestCategories`: at least three positive and one negative case for each category, with exact line, target and certainty. Commands include `apt/apt-get/dpkg/pip/npm`, `curl/wget/git clone`, `install/cp/mv/tee/ln/sed -i`, `rm`, `mkdir`, `chmod/chown/setcap`, `systemctl enable`, `crontab`, `useradd`.
- `TestWrappers`: `sudo -u x env A=b rm f`; `bash -c '...'` to depth 3; `eval "$x"` unresolved.
- `TestPipeToShellLinksEvidence`; `TestHeredocTarget`; `TestStartupFiles`; `TestContextAttributes`.
- `TestExcerptsRedacted`; `TestGolden` (deterministic across 20 runs).

Commit: `feat: classify shell installer operations`

### Task 6: Debian package reader

**Files:** `internal/packages/{ar,decompress,control,inspect,names}.go`, `internal/packages/debtest/build.go`, tests

**Produces:** `packages.Inspect(ctx, f *os.File, Limits) (Package, error)`; `Package{Name, Version, Architecture, Description, Maintainer, Dependencies, Files, Conffiles, Scripts, SHA256, Size, Members, Evidence, Limitations}`. `debtest.Build(Spec) []byte` makes fixtures without `dpkg-deb`.

- `TestInspectCompressions`: none, gz, xz, zst; bz2 gives an unsupported error.
- `TestAgainstDpkgDeb`: builds a fixture with `dpkg-deb`, compares fields and listing; skipped if absent.
- `TestMalformed`: bad magic, wrong order, missing control, bad size, truncated, duplicate fields, second `control.tar`.
- `TestExtraMembers`: `_x` before `data.tar` and members after it are listed; an unknown member before `data.tar` is an error.
- `TestUnsafeEntriesReported`: `../x`, `/x`, NUL, climbing relative symlink and hardlink, device, FIFO, setuid; other entries still listed. An ordinary absolute symlink is not flagged.
- `TestLimits`: bytes, entries, control size, path length, dictionary size; a bomb stops with memory below 256 MiB.
- `TestCancellation`; `TestChangedDuringRead`; `TestNothingWritten`; `FuzzAr`, `FuzzControl`.

Commit: `feat: inspect Debian packages without extraction`

### Task 7: Inspection use case and CLI

**Files:** `internal/assessment/assessment.go`, `internal/app/{app,inspect}.go`, `internal/cli/{inspect,history,assessment,render}.go`, tests

**Produces:** `app.New(Config, *storage.Store, Deps) *App`; `App.Inspect(ctx, name string, f *os.File, InspectOptions) (assessment.Assessment, error)`. File type is decided by content, not extension.

- `TestInspectScriptCLI`, `TestInspectDebCLI`: text and JSON; saved, then shown by `history` and `assessment show`.
- `TestExitCodes`: 0, 1, 2, 5; `TestStdoutIsPureJSON`; `TestHostileFilenameSafeInTerminal`; `TestRefusesFIFOAndDirectory`; `TestNoSave`; `TestRefusesRoot` (injected uid; no flag or variable changes it in a release build).

Commit: `feat: add artifact inspection commands`

**Review gate A:** independent security review of Tasks 2–7.

---

## Milestone 3 — Snapshots and comparison

### Task 8: Filesystem collector

**Files:** `internal/platform/walk_linux.go`, `internal/snapshot/{scope,exclude,filesystem}.go`, tests

**Produces:** `snapshot.Scope{Roots, Targets, Exclude []string, Components []Component, Limits}`; `Scope.Normalize() (Scope, error)`; `Collector interface { Component() Component; Collect(ctx, Scope, Sink, Progress) (Coverage, error) }`; `Coverage{Status, Issues, IssueTotal, Excluded, LimitsHit}`.

- `TestMetadataAndHash`; `TestSymlinkRecordedNotFollowed`; `TestDirectorySwappedForSymlink` (hook between list and open).
- `TestSensitivePathsProtected`: metadata-only paths are listed but never opened; excluded paths are not listed; both hold when named as a root or target. Public apt keyrings are hashed.
- `TestTargets`: present and absent targets recorded; `/bin/x` resolved through the root alias; a target below a symlinked directory is not followed; a target directory is not descended; targets outside the boundary are not touched without approval; targets outside approved roots are not hashed.
- `TestUnstableFile`: a file changed while hashing is marked unstable, with no hash.
- `TestIssueTruncationIsRecorded`; `TestFilesystemIdentityRecorded`.
- `TestDeniedDirectoryIsPartial`; `TestFIFODoesNotBlock`; `TestOddFilenames`; `TestLimitsRecorded`; `TestHashBudgetIsDeterministic`; `TestCancellation` (under 1 s); `TestRefusesVirtualFilesystems`; `TestMissingRootIsReported`.

Commit: `feat: collect scoped filesystem metadata`

### Task 9: Other collectors and snapshot workflow

**Files:** `internal/platform/{dpkgstatus,procnet,systemctl,identity}.go`, `internal/snapshot/{packages,services,sockets,config,engine}.go`, `internal/app/snapshots.go`, `internal/cli/snapshot.go`, tests

**Produces:** `snapshot.Engine.Create(ctx, name string, Scope, Progress) (Meta, error)`; `platform.Host` interface with fixture and real implementations.

- `TestDpkgStatusParse` (half-installed, malformed stanza); `TestProcNetParse` (IPv4 and IPv6 byte order, UDP, malformed lines); `TestSystemctl` (absent, no user manager, timeout, oversized, denied); `TestRootAliasesRecorded`.
- `TestOneCollectorFailsOthersSurvive`; `TestCancelledSnapshotDiscarded`, `TestKeepPartial`; `TestDuplicateNameRefused`.
- `TestSnapshotCLI`: create, list, show, delete, JSON and text, with a temporary root and fixture host; `--for` with a package and an assessment.
- `TestRealHostReadOnly` (tag `hostread`): collects packages, services and sockets on this machine and stores nothing.

Commit: `feat: add package, service, socket and configuration snapshots`

### Task 10: Comparison

**Files:** `internal/diff/{diff,coverage}.go`, tests

**Produces:** `diff.Compare(ctx, a, b diff.Side, Options) (Result, error)`; `Side{Meta, Items func(Component) iter.Seq2[Item, error]}`; `Result{Changes, Unavailable, CoverageChanges, Limitations}`.

- `TestFileChanges`, `TestPackageChanges`, `TestServiceChanges`, `TestSocketChanges`, `TestConfigChanges`: each category, before and after.
- `TestUnavailableIsNotRemoved`; `TestDeniedDirectoryIsUnknown`; `TestScopeChange`; `TestMissingHashIsUnknown`; `TestAbsentTargetThenPresentIsAdded`; `TestMetadataOnlyChange`; `TestTruncatedCoverageBlocksAbsence`; `TestUnstableIsUnknown`; `TestFilesystemReplaced`; `TestDifferentUser`; `TestMtimeOnlyIsNoChange`; `TestIncompatibleHosts`; `TestSelfCompareEmpty`; `TestDeterministic` (shuffled insert order); `TestLargeCompareMemory` (200,000 items a side, bounded heap).

Commit: `feat: compare snapshots deterministically`

---

## Milestone 4 — Assessment and reports

### Task 11: Correlation

**Files:** `internal/correlation/{correlate,paths}.go`, tests

**Produces:** `correlation.Correlate(predicted []evidence.Evidence, d diff.Result, Context) []evidence.Evidence`, with the outcome in `Attributes["outcome"]`.

- One table test per outcome in §9, plus `TestOperationSemantics` (create, modify, delete, mode, owner, link, enable against each kind of change), `TestMergedUsr`, `TestHomeMapping`, `TestDirectoryPrefixBoundary` (`/opt/a` does not match `/opt/ab`), `TestDownloadIsInsufficient`.
- `TestNoCausalWording`: no explanation contains "caused", "because of the installer" or "proves".

Commit: `feat: correlate predictions with observed changes`

### Task 12: Rule engine

**Files:** `internal/rules/{schema,load,match,evaluate}.go`, `rules/default.yaml`, `internal/cli/rules.go`, tests

**Produces:** `rules.Load(io.Reader) (Set, []Problem)`; `Set.Evaluate([]evidence.Evidence) []Finding`; `Finding{ID, RuleID, RuleVersion, Title, Category, Level, Confidence, Explanation, Recommendation, FalsePositives, EvidenceIDs}`.

- `TestInvalidRules`: unknown field, duplicate ID, bad regex, alias bomb, oversized, deep nesting, `issue` matching PREDICTED; each problem has a line.
- `TestOperators`; `TestDefaultRules`: a match and a near-miss for each of the twelve categories; `TestRoutineInstallIsNotIssue`; `TestFindingsReferenceExistingEvidence`.
- `TestRulesCLI`: list and validate, exit codes 0 and 1.

Commit: `feat: add declarative security rules`

### Task 13: Comparison command and reports

**Files:** `internal/app/{compare,report}.go`, `internal/report/{model,json,markdown,html}.go`, `internal/report/templates/report.html`, `internal/cli/{diff,report,doctor}.go`, tests

**Produces:** `App.Compare(ctx, a, b string, CompareOptions) (assessment.Assessment, error)`; `report.Render(w io.Writer, Format, assessment.Assessment, Options) error`.

- `TestDiffAgainstAssessment`: fixture package plus two snapshots of a temporary tree gives consistent, not-observed and unmatched results.
- `TestReportFields`: every field in mission §16 in every format. `TestReportHostileInput`: script tags, attribute breakouts, Markdown links and control characters are inert; HTML is parsed and has no script, event handler or external reference.
- `TestNoSafetyClaims`; `TestHostIdentityOmittedByDefault`; `TestNoOverwriteWithoutForce`; `TestFailOnAndStrict` (exit 3 and 4; equal denials do not trigger 4); `TestDoctor`.

Commit: `feat: add comparison assessments and reports`

**Review gate B:** independent review of Tasks 8–13, focused on false claims and collection safety.

---

## Milestone 5 — Web workspace

### Task 14: Secure local server and jobs

**Files:** `internal/auth/session.go`, `internal/api/{server,middleware,jobs}.go`, `internal/webui/embed.go`, `internal/cli/ui.go`, tests

**Produces:** `auth.Manager.Exchange(token) (Session, error)`; `api.New(*app.App, *auth.Manager, Options) http.Handler`; `Jobs.Start(kind, func(ctx, Progress) (any, error)) (ID, error)`.

- `TestTokenSingleUseAndExpiry` (including 50 concurrent exchanges, one success); `TestLogoutRevokes`; `TestKeysDieWithServer`; `TestNoSecretsInLogs`; `TestIdleExpiry`; `TestExchangeRateLimit`; `TestEveryDataRouteRequiresSession` (walks the route table; cookie alone and key alone are both refused).
- `TestHostAndOrigin`: `evil.test`, `127.0.0.1.evil.test`, missing and `null` origin; `TestSecurityHeaders`; `TestNonLoopbackRefused`; `TestBodyLimit`; `TestSlowClientTimeout`.
- `TestJobCancelAndLimit`; `TestShutdownCleansTemp`; `TestStaticPathTraversal`.

Commit: `security: add authenticated loopback server`

### Task 15: Application API

**Files:** `internal/api/{inspections,snapshots,comparisons,assessments,findings,rules,reports,settings,overview}.go`, `docs/API.md`, tests

**Produces:** the §13 route groups; errors are `{"error":{"code","message"}}`.

- A success, invalid-input and not-found test for each group; `TestUploadInspection` (temporary file removed on success, failure and disconnect); `TestPagination`; `TestDeleteNeedsConfirmation`; `TestSettingsCannotWeakenExclusions`; `TestAPIAndCLIAgree` (same artifact, same evidence IDs).

Commit: `feat: expose application API`

### Task 16: Frontend foundation

**Files:** `web/` (configuration, `src/api/`, `src/app/`, `src/components/`, `src/styles.css`), tests

**Produces:** typed client; `useResource` and `useJob`; `EvidenceBadge`, `Availability`, `DataTable`, `DetailPanel`, `ConfirmDialog`, `EmptyState`, `ErrorState`, `LoadingState`; shell with navigation, skip link and theme control.

- Component tests for keyboard use, dialog focus, sorting and filtering, all state components, text label on every badge, and token exchange removing the fragment from the address bar.

Commit: `feat: establish web workspace`

### Task 17: Inspection, assessment and finding pages

**Files:** `web/src/pages/{Overview,Inspect,Packages,Assessments,AssessmentDetail,Findings}.tsx`, tests

- Loading, empty, error and populated tests per page; upload progress and cancel; unresolved behaviour shown separately; package file inventory search; findings link to evidence.

Commit: `feat: add inspection and findings pages`

### Task 18: Snapshot, change, rule, report and settings pages

**Files:** `web/src/pages/{Snapshots,SnapshotDetail,Changes,Rules,Reports,Settings}.tsx`, tests

- Scope form, progress and cancel; coverage and unavailable components; comparison with optional assessment; change filters; rule validation; report preview in a sandboxed frame; export; confirmed deletion.

Commit: `feat: add snapshot, change and report pages`

### Task 19: End-to-end and visual checks

**Files:** `web/e2e/*.spec.ts`, `scripts/e2e-server.sh`

- Playwright against the real binary, with temporary state and roots: sign-in, script and package inspection, two snapshots around a fixture change, correlated comparison, report export, deletion, keyboard-only path.
- axe with no serious or critical violations on every page in both themes; no horizontal scrolling at 360, 768 and 1440 px; screenshots inspected by eye.

Commit: `test: cover workspace workflows end to end`

**Review gate C:** independent review of Tasks 14–19 against T11–T14.

---

## Milestone 6 — Quality and release

### Task 20: Benchmarks

**Files:** `internal/bench/*_test.go`, `scripts/bench.sh`, `docs/BENCHMARKS.md`

- Every measurement in mission §19, with machine, versions, dataset, method and repeated runs. Targets are set after the baseline and regressions fixed.

Commit: `perf: record measured benchmarks`

### Task 21: Security and dependency review

**Files:** `docs/{SECURITY_REVIEW,DEPENDENCY_LICENSES}.md`, `THIRD_PARTY_NOTICES.txt`

- Each threat T1–T23 mapped to a passing test or recorded residual risk; `govulncheck`, `npm audit`, licence compatibility; longer fuzz runs; `strace` confirms inspection starts no process and opens no network connection. All critical and high findings fixed.

Commit: `security: complete V1 security review`

### Task 22: Packaging and acceptance

**Files:** `scripts/{package,smoke}.sh`, `docs/{INSTALLATION,CLI,V1_ACCEPTANCE_REVIEW,RELEASE_NOTES_v1.0.0}.md`, final README, CHANGELOG and HANDOVER

- `make release` builds the frontend, a static amd64 binary, archive and `SHA256SUMS`; two builds are identical.
- The smoke test unpacks into a temporary home, follows INSTALLATION.md exactly, runs every CLI command and the UI, then removes it.
- Each definition-of-done line in mission §28 is linked to its evidence.

Commit: `build: prepare Instra 1.0.0 release candidate`

**Final gate:** whole-branch independent review. The owner decides on pushing, tagging and publishing.

---

## Coverage of the mission

| Mission section | Tasks |
|---|---|
| 7 Shell | 4, 5, 7 |
| 8 Packages | 6, 7 |
| 9 Snapshots | 8, 9 |
| 10 Comparison | 10 |
| 11 Evidence and correlation | 2, 11 |
| 12 Rules | 12 |
| 13 Persistence | 3 |
| 14 CLI | 1, 7, 9, 12, 13, 14 |
| 15 Workspace | 14–19 |
| 16 Reports | 13 |
| 17–18 Architecture, security | 1, 14, 21 |
| 19 Performance | 20 |
| 23 Testing | all |
| 25 Documentation | 1, 15, 20–22 |
| 28–29 Done, deliverables | 22 |
