# Remediation review of version 1.0.0

This document records what was done about the [independent audit](INDEPENDENT_AUDIT.md)
of commit `179188a`, which ended with NO-GO. The audit itself is unchanged.

**Result:** all 17 findings are fixed. A fresh review then found 10 high and 18 medium
problems in and around the corrected code; those are fixed too. What remains is
listed under [Remaining limits](#remaining-limits).

## How it was done

- For each finding, a regression test failed first. The audit's own tests ran only
  with a build tag; they are now part of every test run, in `TestAudit`.
- 154 test cases for the script analyser failed on the audited code, among them 53
  commands that left no evidence and 18 ways to leak a credential.
- Two expectations changed. `pushd /b` now gives the exact directory instead of an unknown
  one. The audit's test for `sed` became stricter: `sed` with a `w`
  command must now name the file it writes, not only `sed`.
- The script analyser was largely rewritten, because most findings had shared causes:
  options without a description, no model of standard input, and secrets recognised
  only by their form.

"Before" is commit `179188a`; "after" is the release commit. Unless another package is
named, the tests are in `internal/analyzer`.

## Findings of the audit

| ID | Severity | Cause | Fix | Regression tests | Before → after |
|---|---|---|---|---|---|
| A-01 | high | `-` and `/dev/stdin` were taken for script names | standard input is followed through pipes, wrappers, blocks and functions | `TestAudit/A-01`, `TestShellInput` | no finding, exit 0 → INS-DYN-002, exit 3 |
| A-02 | high | redirections were only looked at as writes | `<`, `< <()`, here-documents and here-strings are input too | `TestAudit/A-02`, `TestShellInput` | silent → script analysed, or reported as run |
| A-03 | high | unknown options shifted the operands | full option tables for `curl` and `wget`; a word after an unknown option is never shown | `TestAudit/A-03`, `TestCredentials` | password stored as an address → removed |
| A-04 | high | redaction saw only text, not its meaning | values are remembered by the name of their variable or option and removed from all evidence | `TestAudit/A-04`, `TestCredentials`; `TestCredentialsNeverLeaveTheAnalyser` (`internal/cli`) checks the database, output and reports | stored and exported → removed |
| A-05 | high | cached test results; a production import only a test needed | `-count=1` everywhere; the import is gone; development tools are separated from the shipped program | `TestImportBoundaries`, `TestRulesDetectViolations`, `TestPipelineCannotHideFailures` (`internal/archtest`) | failing, reported as passing → passing, uncached |
| A-06 | high | handlers could return without saying anything | a command is known to change nothing, or leaves evidence | `TestAudit/A-06`, `TestNothingIsSilent`, `TestCoverage`, `TestEveryCommandIsNamed`; `TestStrictReportsAnalysisGaps` (`internal/cli`) | exit 0 → evidence, exit 4 with `--strict` |
| A-07 | medium | only shells counted as interpreters | the same input model for Python, Perl, Ruby, Node.js, PHP, Lua and others | `TestAudit/A-07`, `TestInterpreterInput` | not flagged → INS-DYN-002 |
| A-08 | medium | `xargs -I` was ignored | the placeholder is replaced; the item is unresolved | `TestAudit/A-08`, `TestTargets` | wrong path, explicit → correct |
| A-09 | medium | `$OPTS` counted as an operand | words that can expand to options lower the certainty | `TestAudit/A-09`, `TestTargets` | wrong path, explicit → inferred, low confidence |
| A-10 | medium | no limits inside one script | limits for time, commands, argument text and results; what was found is kept | `TestBudgets`, `TestExpansionMemory`; `TestScriptBudgetsAreSeparate` (`internal/packages`) | 120 s, no result → under 1 s, partial result; the worst script found takes about 7 s |
| A-11 | medium | options of account tools were not known | an option table for each tool | `TestAudit/A-11`, `TestAccountsAndServices` | wrong account → correct |
| A-12 | medium | `cd` was trusted in conditions and functions | the directory is known only where every path to it agrees | `TestAudit/A-12`, `TestTargets` | wrong path, inferred → unknown directory |
| A-13 | medium | any action counted as start or enable | an effect for each action; `stop` is its own effect | `TestAudit/A-13`, `TestAccountsAndServices`; `TestStopIsNotDisable` (`internal/correlation`) | "enable" → "stop" |
| A-14 | medium | `chroot`, `--root`, `HOME`, quoted `~` and escapes were ignored | each is modelled, or the target is unresolved | `TestAudit/A-14`, `TestTargets` | wrong path, explicit → correct or unresolved |
| A-15 | medium | a directory without a final `/` counted as a file | the file inside is judged too | `TestAudit/A-15`, `TestCopiesFromUnknownPlaces` | no service finding → found |
| A-16 | low | the end marker of a here-document was a command | input comes from the parser, not from text | `TestAudit/A-16`, `TestShellInput` | invented command → gone |
| A-17 | low | documents were not checked against the code | documents corrected; see below | none; checked by reading | wrong statements → corrected |

## Findings of the fresh review

Two separate AI agents reviewed commit `33206e0`, and then the fixes
at `0c7f555`. The analyser agent also checked `b090f29`, `ee1fc8b` and
`141411a`. In the last one it found no critical or high problem; what it did find is listed
under the remaining limits. They had not written the code and
were told to trust no document or test. **No human has reviewed Instra.** One agent
examined the script analyser and redaction. The other examined storage, reports, rules,
configuration, sessions, API, commands, snapshots, comparison, correlation, packages,
frontend, scripts and CI, including the modules the audit had not read in full.

| ID | Severity | Problem | Regression tests |
|---|---|---|---|
| R-01 | high | A function hid the program of the same name, also from `sudo` and new shells | `TestFunctionsDoNotHidePrograms` |
| R-02 | high | `cp "$DIR/x.service" /etc/systemd/system/` gave no finding, and neither did sudoers, profile and udev directories | `TestCopiesFromUnknownPlaces` |
| R-03 | high | `scp`, `rsync`, `svn` and `aria2c` lost the destination; `nc -e` looked like a download | `TestTransferTools` |
| R-04 | high | More forms of credentials were stored: joined short options, values that start with `/`, settings files, cookies, SQL and others | `TestCredentialForms` |
| R-05 | medium | `su - user script` did not report the script | `TestReviewedCommands` |
| R-06 | medium | Bash text in a POSIX script was read with the wrong grammar | `TestReviewedCommands` |
| R-07 | medium | Wrong targets: `{}.bak`, `tar xzfC`, other unit types, `sudo -i` | `TestReviewedCommands` |
| R-08 | medium | An empty variable before a command hid the command | `TestReviewedCommands` |
| R-09 | medium | A secret that contains a shorter one was removed only in part, at random | `TestRedactionIsDeterministic` |
| R-10 | medium | `authorized_keys` and the SSH server settings had no finding | `TestReviewedCommands`, `TestDefaultRules` |
| R-11 | low | Eight smaller gaps, such as `find` with more than 16 roots or `sed -i -f` | `TestReviewedCommands` |
| R-12 | high | Correlation could not be cancelled and had no limit: a hostile script blocked comparisons and the server's shutdown | `TestWorkIsBounded`, `TestCorrelationCanBeCancelled` (`internal/correlation`), `TestStuckJobDoesNotBlockShutdown` (`internal/api`) |
| R-13 | medium | The summary of a package's files claimed high confidence whatever its inputs were | `TestConfidenceIsTheLowestInput` (`internal/correlation`) |
| R-14 | medium | Deleted data stayed readable in the database file | `TestDeletedDataIsErased` (`internal/storage`) |
| R-15 | high | A predicted `rm -rf /` was "not observed" although everything below it was gone. Found while testing R-12 | `TestRecursiveOperationOnTheRoot` (`internal/correlation`) |
| R-16 | low | Names of one or two letters stay in "private" reports | `TestShortNamesAreAdmitted` (`internal/report`): the report now says so |
| R-17 | low | An unreadable link target counted as a changed one | `TestUnreadableLinkTargetIsUnknown` (`internal/diff`) |
| R-18 | medium | The release compiler was not pinned, and CI did not compare builds | `TestPipelineCannotHideFailures`; CI builds twice |
| R-19 | low | Two guarantees and four parts of the analyser had no test | `TestUnstableFileSaysSo`, `TestReportNeverReplacesAFileThatAppears`, `TestTooManySecretsHideExcerpts` and others |
| R-20 | low | A crafted package can use 10 to 60 s and up to 700 MB within the limits | accepted; see below |
| R-21 | medium | The licence check in CI depended on the locale and would have failed on GitHub | the check itself |
| R-22 | low | A reader in another process held up deletion for 10 s | `TestReaderDelaysErasureOnlyBriefly` (`internal/storage`) |
| R-23 | low | The page said "No rule matched" above a finding about run-time commands | `pages.test.tsx` |
| R-24 | high | Unpacking or copying a tree over `/`, `/etc`, `~` or `/usr/lib` counted as understood. The target was right, but the tree can hold units, cron or sudoers files | `TestTreesOverSystemDirectories` |
| R-25 | high | Passwords in `sed` and `perl` replacements such as `s/password = .*/password = X/` were stored | `TestCredentialsInArguments` |
| R-26 | medium | A unit file with a variable in its name was not reported as a service | `TestTreesOverSystemDirectories` |
| R-27 | medium | Redaction hid ordinary paths such as `~/.ssh/id_demo` | `TestCredentialsInArguments` |
| R-28 | medium | Credentials given by position to known programs, in `printf` formats, or copied through several variables | `TestCredentialsInArguments` |
| R-29 | medium | Rests of R-05, R-08 and smaller gaps: `su -s`, empty assignments, `rsync --remove-source-files`, functions defined in every branch | `TestReviewedAgain`, `TestManyDefinitionsAreCheap` |
| R-30 | medium | Nested `find` with thousands of arguments used 1.5 GB | `TestNestedFindMemory` |
| R-31 | high | Credentials in PHP settings such as `define('DB_PASSWORD', 'X')`, in `secret_key:` lines, and in replacements run through another program were stored | `TestCredentialsInSettings` |
| R-32 | medium | The fix of R-28 hid ordinary words: `apt-get install passwd systemd` removed "systemd" everywhere | `TestOrdinaryWordsAreNotCredentials` |
| R-33 | medium | The fix of R-29 let a function in a nested condition hide a program; `cp -T` and `pushd` gave wrong targets | `TestReviewedThirdTime` |
| R-34 | high | Keys such as `encryption_key: X`, `secretKey: X` and `MYSQL_PWD: X` in settings files were stored, and `printf 'SECRET_KEY_BASE=%s'` with its value | `TestCredentialsInSettings` |
| R-35 | medium | The fix of R-31 read some paths as replacements and hid ordinary words | `TestOrdinaryWordsAreNotCredentials` |

While this was tested, one more defect was found in a test: it closed another test's
network socket through a shared file descriptor, which made `TestUI` fail now and then.
Instra itself was not affected.

## Corrections to earlier documents (A-17)

- "`make check` passes" was not true for commit `179188a`. The Go test cache showed a
  result from before the failing change.
- "10 s per script" described a limit that did not exist.
- "Twelve suspected weaknesses" were real. All are fixed.
- Earlier fuzzing counts of 12 to 25 seconds a run were too short to mean much.

## Older assessments and credentials

Assessments made with a development build before this release can contain
credentials from inspected scripts, for example in an address or a file name. Instra
does **not** change or delete them. To be sure:

1. Look at old assessments, and at reports you exported.
2. Delete those that hold a credential, or inspect the script again. Data that was
   deleted with an older build can still be in unused parts of the database file. To
   remove it and keep the rest, stop Instra and run
   `sqlite3 ~/.local/state/instra/instra.db VACUUM`. Also delete a `backup.db` beside it.
3. Replace the credential if the database or a report may have been copied.

New assessments are redacted before they are stored, and deleted data is overwritten.
This is not a forensic erasure: file systems, backups and drives can keep copies.

## Remaining limits

- Static analysis can be evaded. `--strict` with status 0 means that nothing was left
  open for the analyser, not that a script is harmless.
- Credentials are recognised by names and known forms. One stays visible if it is passed by
  position to an unknown program, has an ordinary name, or uses a rare form: a `password X`
  line in a settings file, `~/.pgpass`, `sed "/password/s/=.*/= X/"`, `MYSQL_PWD = X`,
  `'DB_PWD' => 'X'`, or `printf 'db_password_v2=%s' X`.
- A credential of lower-case letters only is hidden where it is set, but not always where
  the same word appears again. Otherwise ordinary words would disappear from results.
- The opposite also happens: a target that equals a presumed credential is shown as
  `[redacted]`. The result then counts as incomplete.
- Limits are checked between steps, in one process. A kernel-enforced limit would need a
  separate worker process, which the current security boundary forbids. It needs the
  owner's decision ([DECISIONS.md](DECISIONS.md), 26).
- Crafted packages stay within the documented limits, but can use most of them.
- If a comparison reaches the limit for operations on large directories (R-12), the
  differences below them are listed, but not marked as unmatched.
- A script that is downloaded to a file and then run is reported as a script that was
  not analysed. It is not linked to its download.
- `export LD_PRELOAD=…` leaves no evidence: it affects only programs the script starts.
