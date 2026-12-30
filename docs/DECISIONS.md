# Decisions

Decisions made while building V1. The design itself is in
[ARCHITECTURE.md](ARCHITECTURE.md); this file records what was settled later and
what it costs if the choice is wrong.

| # | Decision | Why | Cost if wrong |
|---|---|---|---|
| 1 | Progress is tracked in `docs/PROGRESS.md`, not in a git-ignored ledger | The owner asked for these files as persistent memory | Slightly noisier history |
| 2 | Storage (Task 3) was built after the analysers, snapshots and rules | Its schema depends on their final types | None once complete |
| 3 | A literal variable may be resolved through other literal variables | Installers build paths that way; every step stays literal and unconditional | An `inferred` target could be wrong; it is labelled |
| 4 | `account.change` is an extra category | Adding a user or group is a distinct, security-relevant operation | None |
| 5 | `conflicting` is an extra correlation outcome | A changed object that differs from its declaration is not the same as "no match" | None |
| 6 | The parser's own nesting cap (10,000) is relied on | Measured: 1 MiB nesting patterns finish in under 100 ms with a 256 MiB stack | A pathological script could crash one run |
| 7 | Evidence is created only for notable package files (cap 2,000); the whole file list still takes part in correlation | A 100,000-file package would bury useful evidence | A file is visible only in the file list |
| 8 | A dependency is related only if it was added | Dependencies are usually installed already, so "not observed" would be noise | A missing dependency is not pointed out |
| 9 | No `settings`, `reports`, `comparisons` or `rule_versions` tables | Settings live in the TOML file, reports are rendered on demand, and findings store their rule text and version | A later feature needs a migration |
| 10 | An existing state directory with wider permissions is refused, not changed | `--state-dir` could name a directory that others need | The user must run `chmod` once |
| 11 | A group-writable configuration file is accepted only for a user-private group (gid = uid) | That is the default umask on Debian-based systems | A hand-made group with that number could edit it |
| 12 | A comparison stores a copy of the artifact's evidence | Its findings stay traceable after the artifact's assessment is deleted | More disk space |
| 13 | At most 100,000 evidence items are stored per assessment, plus any that findings cite | Bounds memory and disk; the total is reported as incomplete | Very large comparisons are not listed fully |
| 14 | Pruning removes assessments beyond the newest N **and** older than the age | The cautious reading when both are given | Less is deleted than expected |
| 15 | Reports list at most 2,000 evidence items in HTML and Markdown and say how many are left out | Browsers struggle with larger tables; JSON has everything | Readers must use JSON |
| 16 | Gaps that both snapshots share become `coverage.limited` evidence but do not count for `--strict` | ARCHITECTURE §12 excludes equal denials; staying silent about them would hide missing evidence | Users must read the UNKNOWN items |
| 17 | A change to another property of a path or unit is neither a match nor a contradiction | A write says nothing about mode, and a chmod says nothing about content | Fewer `conflicting` results |
| 18 | Units other than service, socket, timer and path are `insufficient`, not collected | Mounts, scopes and slices change constantly during normal use | Enabling a mount or target cannot be confirmed |
| 19 | Reports replace the user and host name where they stand alone, if they have at least three letters | Names also appear inside paths | A short name, or `root`, stays visible |
| 20 | ESLint's cache packages are pinned below their newest release | The newest ones need Node 22, and the project supports Node 20 | Unpin when Node 20 support ends |
| 21 | The disposable browser-test instance is started by `web/e2e/instance.ts`, not by `scripts/e2e-server.sh` | The tests need its one-time link and its fixture paths | No separate demo script |
| 22 | Tasks 16 to 19 share one commit | The shell routes to every page, so no smaller part builds alone | A larger commit to review |
| 23 | A host or user name that equals the distribution's name, or another generic name such as `localhost`, is not replaced in reports | Replacing `kali` damaged package names and kernel versions, and such a name identifies nobody | A reader learns that the default name is in use |
| 24 | A snapshot's own document keeps raw paths; every copy and output is redacted | Two different names could become equal after redaction, which would falsify a comparison | A secret in a directory name is in the private database until the snapshot is deleted |
| 25 | Any behaviour that was not analysed makes an assessment incomplete, including ordinary calls of other programs | The audit showed that "complete" was read as "understood" | `--strict` fails for most real installers; use `--fail-on` for findings alone |
| 26 | Script limits are cooperative, inside one process | A separate, kernel-limited worker process would start a subprocess, which the no-execution boundary forbids; that change would need the owner's approval | A defect in the parser could still use more than a budget |
| 27 | A value of a variable or option that is named like a credential is hidden even if it is harmless | A leaked secret costs more than a hidden name | Some targets are shown as `$NAME` and cannot be compared |
| 28 | A credential that is an ordinary lower-case word is removed from excerpts, but not from paths and names | `postgres` as a password would hide `/var/lib/postgres` | Such a weak password can stay visible in a path |
| 29 | `stop` is an effect of its own | Stopping a service does not decide whether it starts again | None |
| 30 | Development tools under `scripts/` may use the network and start processes; shipped packages may not | The benchmark must measure the real executable | A test proves that no shipped package imports them |
| 31 | The words after an option that `curl` and `wget` do not document are not shown | They can be the value of a newer option, including a password | An address after such an option is `unresolved` |
| 32 | A function hides a program only if it is certainly defined where the call is | One line could otherwise hide any command | A function defined in an `if` is also reported as a program |
| 33 | Correlation judges at most 10 million differences for operations on whole directories | A hostile script could name a large directory thousands of times | Beyond it, operations are "insufficient" and the comparison is incomplete |
| 34 | `authorized_keys` and SSH server settings belong to `access.rules` | They decide who can log in | None |
| 35 | The release is built and published by a workflow that runs for version tags | It builds from the tagged commit on `main`, and no personal token is needed | A compromised GitHub account could publish |
