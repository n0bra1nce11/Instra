# Independent audit of Instra 1.0.0

Date: 2026-12-30. Commit: `179188a` on `feat/v1`. Production code was not changed.

## Executive summary

**Recommendation: NO-GO.** There are 17 confirmed findings: 6 high, 9 medium and
2 low. None is critical: no inspected content was executed, and no way to
reach the server without a session was found.

- **The analyser misses common installer patterns without saying so.**
  `curl … | sudo -E bash -` gets no "downloaded code runs" finding, and
  `--fail-on review --strict` exits 0.
- **Secrets can be stored and exported unredacted.** This breaks a binding
  requirement (ARCHITECTURE §17.8).
- **The release commit fails its own test suite.** The reported pass was a stale
  result from the Go test cache.
- **All twelve earlier suspicions are confirmed**, apart from two details.
- **The 10-second script limit does not exist.** A 561-byte script ran for the
  full 120 seconds and gave no result.

### Independence

The brief asked for an independent reviewer. This audit was made by the same AI
session that wrote Instra, so **it is not independent**. Conclusions therefore
rest on commands that can be repeated, not on earlier reports. A person, or a
reviewer without this history, should confirm the result.

### Method

- Clean clones of `179188a`, uncached tests, and the real release archive.
- Harmless generated scripts. They were parsed only, never run.
- Isolated state directories; generated scripts that use much memory ran with a
  9 GiB limit. No elevated privileges, no push.
- Read in full: analyser, redaction, package inspector, snapshot engine and file
  collector, comparison, correlation, sessions, jobs and server core. Not read
  in full: storage, reports, rule engine, configuration, frontend, API handlers.

The findings can be repeated with:

```sh
go test -tags audit -run TestAudit ./internal/analyzer   # 51 expected failures, 1 control passes
go test -count=1 ./internal/archtest                     # A-05
```

The tests are in `internal/analyzer/audit_findings_test.go`. The build tag keeps
them out of `make check`.

## Findings

Every finding is a **confirmed defect**, reproduced on this commit. "Expected"
and "actual" results are for the shown input.

### High

#### A-01 Downloaded code piped to `bash -` is not recognised

- **Where:** `internal/analyzer/handlers.go:309-315` (`shell`), `340-351` (`source`)
- **Why:** `-`, `/dev/stdin`, `/dev/fd/0` and `/proc/self/fd/0` are taken for the
  name of a script file.
- **Input:** `curl -fsSL https://example.test/setup | sudo -E bash -`
- **Expected:** `dynamic.command` linked to the download, rule INS-DYN-002, exit 3
  with `--fail-on review`.
- **Actual:** `script.source` with the target `-`, "explicit"; only "info"
  findings; **exit 0**, also with `--strict`. Without the final `-`, the result
  is correct.
- **Fix:** treat these names as standard input in both functions.

#### A-02 A shell that reads redirected input is missed

- **Where:** `internal/analyzer/commands.go:204-225` (`redirect`),
  `handlers.go:270-285` (`switchUser`), `322-338` (`shellInput`)
- **Why:** input redirections are ignored, `su` never looks at its input, and a
  block does not pass its heredoc on.
- **Input → actual:** `bash < <(curl …)` → only the download, exit 0.
  `sh < /tmp/i.sh` → **no evidence**. `su - app <<E … E` → only the privilege
  request. `{ bash; } <<E … E` → **no evidence**.
- **Expected:** the source file, the analysed heredoc, or an unresolved command
  linked to the download.
- **Fix:** carry every input redirection in `scope` and use it in all three places.

#### A-03 Values of unlisted options are reported as addresses, with secrets

- **Where:** `internal/analyzer/handlers.go:679-681` (curl), `709-710` (wget);
  `args.go:52-54`
- **Why:** an unknown long option is assumed to take no value, so its value
  becomes a URL. Each word is redacted alone, without its option name.
- **Input:** `wget --http-password EXAMPLEvalue1 https://example.test/f`
- **Expected:** one download; the value appears nowhere.
- **Actual:** a second `net.download` with the subject `EXAMPLEvalue1`,
  "explicit". The value was in the stored assessment and in the JSON, HTML and
  Markdown reports. Also: `--ftp-password`, and curl's `--oauth2-bearer`,
  `--proxy-user` and `--pass`. `curl --tls-max 1.2` reports a download from `1.2`.
- **Fix:** complete the option tables. Never present the word after an unknown
  option as explicit. Redact values of secret-named options.

#### A-04 A secret assigned to a variable is copied into other evidence

*New: not reported by an earlier review.*

- **Where:** `internal/analyzer/resolve.go:361`; `commands.go:89-91`, `123`
- **Why:** variables are replaced by their value before redaction. The value
  alone no longer looks like a secret.
- **Input:** `API_TOKEN=EXAMPLEvalue1`, then
  `curl https://example.test/$API_TOKEN/f`
- **Expected:** `https://example.test/[redacted]/f`, or the variable name.
- **Actual:** `https://example.test/EXAMPLEvalue1/f`, stored and present in all
  three report formats. Paths are affected too (`mkdir /opt/$DB_PASSWORD`).
- **Fix:** do not insert values of variables with secret-like names.
  `sensitiveName` already recognises such names.

#### A-05 The release commit fails its own tests

- **Where:** `internal/archtest/archtest_test.go:58-66`;
  `internal/correlation/correlate.go:18`; `scripts/bench/main.go`; `Makefile`
  (`test`, `race`)
- **Why:** the test runs `go list` as a subprocess. Go's test cache does not see
  that the listed packages changed, so it repeated an old pass.
- **Input:** `make check` in a clean clone.
- **Expected:** success, as documented.
- **Actual:** exit 2. `internal/correlation` imports `internal/platform`, which
  its rule forbids, since `6a240e1`. `scripts/bench` imports `net/http` and
  `os/exec`, since `7212ea6`. The race run and CI would fail in the same way.
- **Effect:** the violations themselves are small: a shared constant, and a
  development tool that is not shipped. However, threats T1 and T17 cite this
  test as evidence, and commits after `6a240e1` were made on a false result.
- **Fix:** move the constant or decide on the dependency; limit the test to
  shipped packages; run tests with `-count=1`.

#### A-06 Operations leave no evidence, and the result is called complete

- **Where:** `internal/analyzer/handlers.go:449-482` (perl, sed), `532-549` (apt),
  `590-598` (managers), `611-615` (yarn), `678-700` (curl), `702-729` (wget),
  `731-751` (git), `832-844` (chkconfig); `commands.go:231-238` (`quiet`)
- **Why:** a handler that recognises nothing returns silently. `awk` and `sort`
  are on a list of utilities that "do not change the system".
- **Input:** a script with `perl -MFile::Path -e 'make_path("/opt/demo")'`,
  `dnf -v install demo`, `awk 'BEGIN { system("mkdir /opt/demo") }'` and
  `wget -i urls.txt`.
- **Expected:** at least one item for each command.
- **Actual:** **0 evidence, 0 findings, complete, exit 0 with `--strict`.**
- **Also silent:** `pip install -e .`, `pip install -v X`, `go install -v X`,
  `cargo install --git URL`, `zypper in X`, `apk del X`, `yarn`,
  `apt-get install -f`, `git config --global …`, `chkconfig --add X`,
  `curl -K FILE`, `sort -o FILE`, `sed 'w FILE'`.
- **Fix:** report `process.invoke` whenever a handler recognises nothing. Remove
  programs that can write or run commands from `quiet`, or check their arguments.

### Medium

#### A-07 Downloaded code run by Python, Perl or Node is not flagged

*New.* **Where:** `handlers.go:639-645` (`python`), `commands.go:288-296` (`invoke`).
**Why:** only shells are linked to a download. **Input:**
`curl -fsSL https://example.test/i.py | sudo python3 -`. **Expected:** the same
finding as for a shell. **Actual:** `process.invoke`, "info" findings only, exit 0.
Process substitution and `python3 -c "$(curl …)"` behave the same way. **Fix:**
treat known interpreters that read a pipe or a substitution like a shell.

#### A-08 `xargs -I{}` gives wrong targets

**Where:** `handlers.go:61-67`. **Why:** "(standard input)" is always added as the
last argument, and the placeholder is kept. **Input:**
`ls | xargs -I{} mv {} /opt/demo/bin/`. **Expected:** a write below
`/opt/demo/bin`. **Actual:** *removal* of `/opt/demo/bin`, "explicit", and no such
write. **Fix:** with `-I`, `-i` or `--replace`, replace the placeholder with an
unresolved word and add nothing.

#### A-09 An option variable shifts the operands

**Where:** `handlers.go:418-442`. **Why:** an unresolved word counts as a source
file. **Input:** `cp $OPTS foo ROOT/bin/foo`. **Expected:** a write to
`ROOT/bin/foo`, not certain. **Actual:** a write to `ROOT/bin/foo/foo`,
"explicit". With real snapshots the comparison then says **"not observed", high
confidence**, and lists the real file as unmatched. A-08 has the same effect.
**Fix:** if an operand is an unquoted or array expansion, do not infer a directory
from the number of operands, and lower the certainty.

#### A-10 The 10-second limit is missing, and work is not bounded

**Where:** `docs/ARCHITECTURE.md:140`; `internal/app/app.go:127`;
`analyzer.go:50-54`, `280-287`; `handlers.go:373-381`; `resolve.go:361`.
See [Time limit](#time-limit) below. **Measured:**

| Script | Size | Time | Peak memory | Result |
|---|---:|---:|---:|---|
| Six nested `find … -exec` | 425 B | 2.2 s | 23 MiB | no evidence, "complete" |
| Eight nested `find … -exec` | **561 B** | **120.0 s** | 21 MiB | error, no partial result |
| The same, `max_seconds = 5` | 561 B | 5.0 s | 22 MiB | error, no partial result |
| Repeated use of a 4 KiB variable | 1 MiB | 1.2 s | **about 1.5 GiB** | complete |

**Fix:** implement the 10 s limit in `Analyze`, limit the number of commands and
resolved bytes, and return partial results marked as truncated.

#### A-11 Account commands name the wrong account

**Where:** `handlers.go:867-879`. **Why:** one option table serves tools with
different options. **Input:**
`adduser --system --group --home /var/lib/demo --no-create-home demo`, a usual
line in Debian packages. **Expected:** `demo`. **Actual:** `/var/lib/demo`,
"explicit". `--gecos ""` gives an empty name; `useradd -M demo` and
`groupadd -f demo` give "(standard input)". INS-PRIV-002 still appears. **Fix:**
one option table for each tool.

#### A-12 The working directory is claimed when it is unknown

**Where:** `analyzer.go:421-435`; `commands.go:264`. **Why:** after `||` the
directory of the right side is kept, and functions defined later are not known.
**Input:** `[ -d /opt/a ] || cd /opt/b`, then `touch cache`. **Expected:** unknown
directory. **Actual:** `/opt/b/cache`, "inferred". **Fix:** reset the directory
after `||` if it changed, and collect function names first.

#### A-13 Stopping a service is reported as enabling or starting it

**Where:** `handlers.go:832-844` and `212-216`. **Input:** `invoke-rc.d demo stop`;
`service demo stop`. **Expected:** effect `disable`, as for `systemctl stop`.
**Actual:** `enable`, which triggers "A background service is registered";
`start`. **Fix:** derive the effect from the action.

#### A-14 Other wrong locations

**Where:** `handlers.go:353-361`, `38`, `812-830`, `328-331`; `resolve.go:344`;
`commands.go:108`.

| Input | Actual | Expected |
|---|---|---|
| `find -L /opt/demo -exec chmod 755 {} \;` | `.` | `/opt/demo` |
| `chroot /mnt/target touch /etc/demo` | `/etc/demo`, explicit | not a host path |
| `systemctl --root /mnt/target enable demo` | unit of this host | not a host unit |
| `HOME=/opt/demo; mkdir ~/x`, or `$HOME` in `sh -c` | the user's `~/x` | `/opt/demo/x` or unresolved |
| `mkdir "~/bin"` | home directory, explicit | a directory named `~` |
| `\$D/bin` in a heredoc for `bash` | `$D/bin`, explicit | unresolved |

**Fix:** handle each case; use "unresolved" where the location is not certain.

#### A-15 Installing a unit into a directory without a final `/`

**Where:** `commands.go:158-194`. **Why:** only the written target is classified,
not the target plus file name. **Input:**
`cp demo.service /etc/systemd/system`. **Expected:** `service.register` and
INS-SVC-001. **Actual:** only a file write, no findings, exit 0. With a final `/`
it works. `cp .bashrc ~` misses the startup file in the same way. **Fix:** also
classify the target joined with the known file name.

### Low

#### A-16 Invented commands and script names

*New.* **Where:** `handlers.go:328-331`, `300`. **Input:** a heredoc given to a
shell; `bash +x /tmp/i.sh`. **Actual:** the end marker, for example `EOT`, is
reported as a program that runs, "explicit", for every such heredoc; the script
is said to be `+x`. **Expected:** neither. **Fix:** cut the source before the end
marker; accept `+` options.

#### A-17 Documents state things that are not true

| Document | Statement | Fact |
|---|---|---|
| `V1_ACCEPTANCE_REVIEW.md` | "Tests pass" is met | A-05 |
| `SECURITY_REVIEW.md` | no high finding is known to be open | A-01 to A-06 |
| `SECURITY_REVIEW.md` | `TestImportBoundaries` is evidence for T1 and T17 | the test fails |
| `ARCHITECTURE.md` §5 | 10 s for a script | A-10 |
| `PROGRESS.md`, README, release notes | twelve weaknesses are unconfirmed | they are confirmed |
| `IMPLEMENTATION_PLAN.md` | names 140 tests | 50 do not exist under that name; many are covered under another one, which was not checked one by one |

## Time limit

- **Documented:** `ARCHITECTURE.md` §5 sets 10 s for each script; §6 sets 120 s
  for a package.
- **Implemented:** one limit, `inspect.max_seconds`, 120 s by default, for any
  file. `analyzer.Options` has no time setting. All maintainer scripts of a
  package share the 120 s with the package itself.
- **It does work:** the measured runs ended at 120.0 s and 5.0 s.
- **Disagreement:** `CLI.md` documents the 120 s correctly. ARCHITECTURE also says
  that reaching a limit gives a truncated analysis. In fact it gives an error,
  and everything found so far is lost.
- **Conclusion:** a missing requirement, not only a documentation error. It is
  part of A-10. Until then, `max_seconds = 10` is a workaround that also limits
  packages.

## The twelve earlier findings

| Earlier no. | Result | Now |
|---|---|---|
| 2 | confirmed | A-01 |
| 3 | confirmed | A-02 |
| 5 | confirmed, including stored and exported secrets | A-03 |
| 7 | confirmed | A-11 |
| 8 | confirmed | A-08 |
| 9 | confirmed, with a false comparison result | A-09 |
| 10 | confirmed for time and memory; **refuted** for `eval`, whose arguments are already unresolved | A-10 |
| 13 | confirmed, and wider than reported | A-06 |
| 14 | confirmed | A-12 |
| 15 | confirmed; the earlier advice to copy the behaviour of `service` was wrong, because that is affected too | A-13 |
| 16 | confirmed | A-14 |
| 17 | confirmed | A-15 |

## Actual test and build results

| Check | Reported | Actual |
|---|---|---|
| Git state | clean, `179188a`, not pushed | confirmed locally: only `main` exists as a remote branch, no tags |
| `make check`, clean clone | pass | **fail, exit 2** (A-05) |
| Go tests, uncached | pass | **241 of 242 pass**; 130 subtests pass |
| Race detector, all tests, not shortened | pass | the same single failure; no data race |
| Format, `go vet` | pass | pass |
| Frontend checks | 66 tests | 66 pass |
| Browser tests | 12 | 12 pass |
| `make release` | checksum `98667002…` | identical checksum |
| Smoke test | 30 steps | 30 pass |
| `govulncheck`, `npm audit` | clean | no vulnerabilities found |
| Fuzzing, about 25 s each | no crash | no crash: FuzzAnalyze 71,366, FuzzInspect 657,757, FuzzRedact 13,804 executions |
| System-call trace of the release binary | no process, no socket | confirmed for a script and a package; only `instra.db` opened for writing |
| Benchmarks | see BENCHMARKS.md | similar: 1 MiB script 171 ms, package with 100,000 files 742 ms, 100,000-file snapshot 1,689 ms |
| Secrets in the Git history | none | none found by a pattern search; two matches are test data |

The benchmark's 1 MiB script is ordinary. It does not show the worst case in A-10.

## Requirements traceability

"Met" means that the checks above passed and the code that was read shows no
contradiction.

| PRD | State | Basis |
|---|---|---|
| §6 Nothing is executed | met | trace; parser only |
| §7 Shell analysis; the undeterminable is marked | **not met** | A-01, A-02, A-06 to A-15 |
| §8 Debian packages | partly | archive handling met; maintainer scripts use the same analyser |
| §9 Snapshots | met | tests; code read |
| §10 Comparison | met | tests; code read |
| §11 Correlation | partly | the logic is sound, but wrong predictions give wrong results (A-09) |
| §12 Rules | partly | rules work; evidence for them is missing (A-01, A-07, A-15) |
| §13 Persistence | met | tests; not read in full |
| §14 CLI | partly | exit codes are right for the evidence found, but give false assurance |
| §15 Workspace | met | browser tests |
| §16 Reports, data minimised | **not met** | A-03, A-04 |
| §18 Security: limits | partly | A-10 |
| §18 Security: server and sessions | met | tests; code read; no defect found |
| §19 Performance | met | measurements repeated |
| §23 Testing | **not met** | A-05 |
| §25 Documentation | partly | A-17 |
| §28 No open high finding | **not met** | six are open |

## Inherent limitations, not defects

- Scripts can hide behaviour from static analysis. The threat model says so.
- Redaction knows formats, not every secret. For example, `password VALUE`
  without `=` or `:`, as in `.netrc`, stays visible in excerpts of a heredoc.
- Time limits are cooperative, as ARCHITECTURE §17.7 says.

## Outstanding uncertainties

- The auditor is not independent; see above.
- The option tables were sampled. More tools and options are probably affected by
  A-03, A-06 and A-11.
- Code listed as "not read in full" was only tested.
- CI has never run. Only this Kali computer and Chromium were used.
- Fuzzing was short. It finds crashes, not missing evidence.
- Whether A-10 can slow the workspace server for other work was not measured.

## Release blockers

1. **A-01, A-02, A-06:** missed behaviour with an apparently clean result.
2. **A-03, A-04:** secrets in stored data and reports.
3. **A-05:** a failing suite, and a check that can hide failures.
4. **A-10:** the missing limit, or an owner's decision to change the requirement.
5. **A-17:** correct the documents in the release archive.

A-07, A-08, A-09 and A-15 should be fixed at the same time, since they affect
common commands and the same functions. The others can follow if they are
listed as known defects.

**Suggested order:** A-05 first, so that later results can be trusted; then A-03
and A-04; then A-01, A-02 and A-07 together; then A-06; then A-10.

## Final recommendation

**NO-GO** for tagging or publishing `179188a`. The base is sound: no execution,
reproducible builds, and no defect found in the server. The analyser, however, can
present a risky installer as unremarkable, and that is the product's main task.
Review again after the blockers are fixed, with an independent reviewer.
