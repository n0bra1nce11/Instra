# Instra V1 — Technical Design

Status: **approved with amendments** (2026-12-29). Section 17 holds the owner's
mandatory amendments and prevails wherever it differs from an earlier section. Companion documents: [PRD.md](PRD.md),
[THREAT_MODEL.md](THREAT_MODEL.md), [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md).

## 1. Intent

Linux users run installers they cannot easily see into. Instra gives them
evidence: what a script or `.deb` declares and could do, what changed on the
system between two snapshots, and how far the two agree.

**Goals.** The ten V1 modules in the mission, usable entirely from the CLI and
also from a local web workspace, in one unprivileged Go executable.

**Non-goals.** Executing or tracing installers, rollback, remediation, remote
scanning, other package formats, AI, cloud services, privileged agents.

**Anti-goals: V1 has failed, even if every feature works, if it**

- says or implies that software is safe, or shows a single "security score";
- presents a before/after difference as proof of what an installer did;
- reports something it could not read as absent, removed or unchanged;
- executes, sources or fetches anything belonging to an inspected artifact.

## 2. Approaches considered

| Approach | Trade-off |
|---|---|
| **A. Modular monolith; CLI and HTTP both call one `app` service (chosen; set by the mission)** | One implementation of every analysis. Needs discipline to keep the transports thin. |
| B. Long-running daemon with a thin CLI client | Shared cache and jobs, but a persistent process, IPC authentication, and a CLI unusable in CI without the daemon. |
| C. CLI emitting JSON files and a static viewer | Simplest, but no history, snapshot workflow or sessions in the workspace. |

## 3. Structure

```
cmd/instra            process entry, exit codes, signal handling
internal/cli          Cobra commands and terminal rendering
internal/api          HTTP handlers, middleware, job endpoints
internal/auth         launch tokens, sessions, CSRF tokens
internal/webui        embedded compiled frontend
internal/app          use cases; the only layer transports may call
internal/analyzer     shell source -> evidence
internal/packages     .deb stream -> metadata + evidence
internal/snapshot     collectors -> snapshot items + availability
internal/diff         two snapshots -> changes + evidence
internal/correlation  declared/predicted x observed -> outcomes
internal/rules        YAML rules x evidence -> findings
internal/assessment   assessment aggregate and lifecycle
internal/report       assessment -> JSON / HTML / Markdown
internal/storage      SQLite repositories, migrations, retention
internal/evidence     shared types (imports nothing internal)
internal/sanitize     redaction, terminal and text escaping
internal/platform     /proc, dpkg, systemctl, passwd adapters; fd-safe walking
internal/config       TOML configuration and XDG paths
rules/                embedded default rules (YAML)
web/                  React/TypeScript source
```

Dependencies point downwards only: `cli, api -> app -> analysis packages ->
evidence, sanitize, platform`. Analysis packages do not import each other,
except that `packages` calls `analyzer` for maintainer scripts. A test enforces
these rules by inspecting `go list` output.

### Data flow

```
install.sh -> analyzer -> PREDICTED --\
app.deb -> packages -> DECLARED, PREDICTED --\
snapshots A,B -> diff -> OBSERVED -----------> correlation -> CORRELATED/UNKNOWN
                                                    |
                              all evidence -> rules -> findings -> storage -> report
```

An **assessment** is the unit users see, of kind `script`, `package` or
`comparison`. A comparison may name one earlier script or package assessment to
correlate against: `instra diff A B --against assessment-001`.

## 4. Evidence schema

```go
type Evidence struct {
    ID          string            // "ev-" + 16 hex of SHA-256 over canonical content
    Class       Class             // DECLARED PREDICTED OBSERVED CORRELATED UNKNOWN
    Category    string            // e.g. "file.write", "service.register"
    Source      Source            // module, artifact, file, line/column range, snapshot IDs
    Subject     Subject           // kind (path, package, unit, socket, url, command), value
    Before      map[string]string // OBSERVED changes only
    After       map[string]string
    Certainty   Certainty         // explicit | inferred | unresolved
    Confidence  Confidence        // high | medium | low
    Availability Availability     // available | partial | denied | excluded | unsupported | error
    Excerpt     string            // redacted, at most 512 bytes
    Explanation string
    Relevance   string            // why it matters for security
    Limitations []string
    Related     []string          // evidence IDs
    Attributes  map[string]string // typed keys documented per category
    ObservedAt  *time.Time
}
```

Class says **where knowledge comes from**; certainty says **how directly the
source states it**. They are never merged. IDs are stable for identical input,
so repeated runs and golden tests agree; exact duplicates get an ordinal suffix.

Shell operation categories: `file.write`, `file.remove`, `dir.create`,
`package.install`, `net.download`, `privilege.request`, `perm.change`,
`owner.change`, `service.register`, `shell.startup`, `schedule.register`,
`repo.change`, `env.access`, `dynamic.command`, `process.invoke`,
`script.source`. Change categories: `file.added|removed|content|mode|owner|link`,
`package.added|removed|version|status`, `service.added|removed|state`,
`socket.added|removed`, `config.changed`, `coverage.changed`.

## 5. Shell analyzer

- Parser: `mvdan.cc/sh/v3/syntax`. The dialect comes from the shebang: `sh` and
  `dash` are POSIX, `bash` is Bash, none is Bash with a limitation recorded.
  Other interpreters return a clear "unsupported" result, not a guess.
- Instra walks the AST; it never imports the module's `interp` or `expand`
  packages. An import test enforces this.
- Words resolve to `explicit` (literal text), `inferred` (a variable with
  exactly one unconditional, literal, top-level assignment in the file) or
  `unresolved`. There is no other substitution. Command substitution,
  arithmetic, globbing and positional parameters are always `unresolved`.
- Relative targets resolve only against a literal, unconditional, top-level `cd`,
  and are then `inferred`. Otherwise the text is shown as written, with an unknown
  base directory, and cannot be used for path matching.
- `$HOME` and `~` are kept symbolic as `~`, never expanded during analysis. If the
  script sets `HOME`, its value is used where it is certain; in a child shell that
  runs as another user, `~` is `unresolved`. A quoted `~` is a file name.
- Wrappers (`sudo`, `doas`, `env`, `command`, `exec`, `nohup`, `xargs`,
  `timeout`) are unwrapped so the inner command is classified too. A literal
  string given to `sh -c`, `bash -c` or `eval` is parsed, at most 3 levels deep;
  a non-literal one is `dynamic.command`, unresolved.
- Standard input is followed through pipes, redirections, here-documents, process
  substitution, blocks, functions and wrappers. A shell that reads literal text
  from the script is analysed; one that reads a file is `script.source`; one that
  reads anything else is `dynamic.command`, linked to the download if there is one.
  The same holds for Python, Perl, Ruby, Node.js, PHP and Lua, whose own code is
  never analysed.
- A credential is recognised by the variable or option that holds it. Its value is
  never resolved into a target, and is removed wherever else it appears. Patterns
  are the second layer.
- Commands that act on another root directory (`chroot`, `--root`) are reported
  below that root, or as `unresolved`; never as changes to this system.
- A command either is known to change nothing or leaves evidence. A known tool used
  in a way that is not understood is `process.invoke` with `unclassified=true`.
- Heredoc and redirect targets are writes. Operations in functions, conditionals
  and loops carry `context` attributes; Instra does not claim they will run.
- A syntax error does not discard what parsed before it: earlier statements are
  reported, and the unparsed remainder becomes `UNKNOWN` evidence with its line.

Limits for each script: 1 MiB, 10 s, 1,000,000 commands (counting repeated analysis
such as `find -exec`), 64 MiB of resolved argument text, 20,000 evidence items and
48 MiB of evidence. Reaching one keeps the results so far, marks the analysis as
truncated and names the limit. Cancelling gives no result. The limits are checked
between steps; they are not enforced by the kernel (§17.7).

**Coverage** is separate from the syntax status. It counts the commands examined,
and those that were not understood: known only at run time, other scripts, other
programs, unclassified uses, and unknown targets. Any of these, a syntax error or a
limit makes the assessment incomplete, which `--strict` reports.

## 6. Debian package inspection

A `.deb` is read as a stream from one open descriptor and **never extracted to
disk**. `dpkg-deb` is not called.

- A small internal `ar` reader requires `debian-binary` (2.x),
  `control.tar[.gz|.xz|.zst]` and `data.tar[.gz|.xz|.zst]`, in that order. As
  `deb(5)` specifies, `_`-prefixed members and members after `data.tar` are
  allowed; Instra lists them without interpreting them.
  bzip2 and lzma data members are valid but rare; they get an "unsupported
  compression" result, which is a documented V1 limitation.
- Tar uses the standard library; xz `ulikunitz/xz`; zstd `klauspost/compress`.
  Decoder dictionary/window size is capped at 128 MiB.
- Entry names are normalised as text. Absolute names, `..`, NULs, duplicate
  paths, relative links that climb out of the package root and device/FIFO
  entries are recorded as evidence and marked unsafe. Nothing is written, so they are
  reported rather than allowed to hide the rest of the listing. Structural
  corruption is an error. Absolute symlink targets are normal in Debian packages:
  they are resolved against the package root and are not flagged for being absolute.
- Maintainer scripts (`preinst`, `postinst`, `prerm`, `postrm`, `config`) go to
  the analyzer. Non-shell scripts are listed as unsupported.
- Executables are identified by mode and ELF/shebang magic bytes. Setuid, setgid
  and world-writable modes are recorded.
- `md5sums` is reported as declared data only. The SHA-256 is an integrity
  measurement. Signatures are not verified, and the output says so.

Limits: 512 MiB package, 4 GiB decompressed, 200,000 entries, 16 MiB for
`control.tar`, 4 KiB per path, 120 s for the whole package. Each maintainer
script also has the budgets of §5, so one expensive script does not cost the rest. All are configurable downwards; raising one
needs an explicit configuration value.

## 7. Snapshots

| Component | Source | Notes |
|---|---|---|
| filesystem | fd-relative walk | see below |
| packages | `/var/lib/dpkg/status` parsed directly | no subprocess |
| services | `/usr/bin/systemctl` `list-units` and `list-unit-files`, fixed arguments, JSON output | system and user managers; no unit name is ever an argument; the environment holds only a validated `XDG_RUNTIME_DIR` |
| sockets | `/proc/net/{tcp,tcp6,udp,udp6}`, `/proc/*/fd` | listening TCP, bound UDP; process shown when readable |
| config | hashes of apt sources, cron, systemd timers, shell startup files | contents are not stored |

**Filesystem walk.** Directories are opened relative to their parent descriptor
with `O_NOFOLLOW`, so replacing a path with a symlink cannot redirect the walk.
Files are opened `O_NOFOLLOW|O_NONBLOCK` and confirmed regular with `fstat`
before hashing. Symlinks are recorded, not followed. The walk stays on the
root's device, and refuses virtual and network filesystem types.

**Default roots:** `/etc`, `/opt`, `/usr/local`, `/usr/bin`, `/usr/sbin`,
`/usr/lib/systemd`, `~/.local/bin`, `~/.config/systemd/user`,
`~/.config/autostart`, and the named shell startup files. The home directory as a
whole is never a default root.

**Targets.** Default roots cover little of what packages install: on the
development host, 24,525 of 1,007,965 packaged paths. So
`snapshot create --for app.deb` (or `--for assessment-001`) also records the exact
paths that artifact declares or predicts, **including that a path is absent**.
Target paths are untrusted and need authorisation; see §17.1. The workspace offers
the same choice. The normal workflow is:

```
instra inspect app.deb                                    -> assessment-001
instra snapshot create --name before --for assessment-001
(the user installs the software)
instra snapshot create --name after --for assessment-001
instra diff before after --against assessment-001
```

**Sensitive paths** have two protection levels, applied under every root and
target. Users can add to them but not remove them.

- *Metadata only* (existence, type, mode, owner, size, mtime; never opened or
  hashed): shadow files, `sudoers` and `sudoers.d`, SSH directories, TLS
  private-key directories, `*.key`, and `*.pem` outside `/etc/ssl/certs`. An
  installer adding `/etc/sudoers.d/x` or changing `authorized_keys` therefore
  stays visible.
- *Fully excluded* (not listed; the exclusion itself is recorded): browser
  profiles, password stores, GnuPG and desktop keyrings, cloud credential
  directories, shell history and Instra's own state.

Public package-signing keys (`/usr/share/keyrings`, `/etc/apt/keyrings`,
`/etc/apt/trusted.gpg.d`) are ordinary files and are hashed.

**Limits:** 250,000 entries, depth 32, 256 MiB per hashed file, 12 GiB hashed in
total, 5 minutes, one hashing worker per CPU up to 4. A file beyond a hashing
limit keeps its metadata and records why its hash is missing. (The default roots on
the development host hold 7.6 GiB in files of 256 MiB or less.)

**Status:** each component is `complete`, `partial`, `unavailable` or `skipped`,
with reasons and up to 1,000 individual path issues plus an exact total. A
cancelled snapshot is discarded unless `--keep-partial` is given.

## 8. Comparison

A merge over items sorted by key, so memory does not grow with snapshot size.

- Both sides must have an available component, or it yields one `UNKNOWN` record
  and no additions or removals.
- An object missing on one side is added or removed only if that side's scope
  covered it. Otherwise it is `coverage.changed`. Scope includes roots,
  exclusions, limits reached and denied directories.
- With a missing hash on either side, content is `UNKNOWN`; a size or mtime
  difference is noted as an indication, not a content change.
- Mtime alone does not create a change.
- Snapshots from different hosts (machine ID, stored only as an app-specific
  hash) or users are incompatible unless `--allow-incompatible` is given, and the
  result then carries that limitation.
- Socket identity is protocol, address and port. Ephemeral UDP ports are labelled
  so they do not crowd out useful changes.
- Order is component, category, object key, so output is byte-stable.

## 9. Correlation

Subjects match by kind: exact path; path beneath a predicted directory;
package name with architecture; unit name. Before matching, `/bin`, `/sbin` and
`/lib*` are mapped through the root symlinks recorded in the snapshot, because
packages may list `/bin/x` where a merged-`/usr` system shows `/usr/bin/x`. `~`
is mapped to the snapshot user's home, with a limitation noting that an installer
run through `sudo` may have used another home.

| Outcome | When |
|---|---|
| `consistent` | the prediction and the observed change match |
| `not_observed` | the target was fully in scope on both sides and did not change |
| `unmatched` | an observed change has no matching prediction |
| `conflicting` | the target changed, but not in the predicted way (e.g. predicted a write, observed a removal) |
| `insufficient` | the prediction is unresolved or snapshots cannot show it (e.g. a download) |
| `incompatible_scope` | the target was outside or incomplete in either scope |

Every comparison carries a fixed statement: snapshots show differences, not
causes; other activity may have occurred between them.

## 10. Rules and findings

```yaml
schema: 1
rules:
  - id: INS-SHELL-001
    version: 1
    title: Installer may modify shell startup files
    category: shell-startup
    level: review          # info | review | issue
    confidence: high
    match:
      all:
        - {field: class, in: [PREDICTED, OBSERVED]}
        - {field: category, equals: shell.startup}
    explanation: ...
    recommendation: ...
    false_positives: ...
```

Operators: `equals`, `in`, `prefix`, `glob`, `regex` (RE2), `exists`, combined by
`all`, `any`, `not`. Unknown fields, duplicate IDs, bad patterns and files over
256 KiB are rejected with a location. `issue` is reserved for conditions directly
established by OBSERVED or DECLARED evidence; validation rejects an `issue` rule
that can match PREDICTED evidence. There is no score. Defaults cover the twelve
initial categories in the mission.

## 11. Storage

SQLite through `modernc.org/sqlite`: WAL, foreign keys on, parameterised queries
only, embedded forward-only migrations, each in a transaction. Before migrating
an existing database Instra makes a SQLite-aware backup (§17.5). A database newer than the binary
is refused.

Location: `${XDG_STATE_HOME:-~/.local/state}/instra` (mode 0700, files 0600).
Instra refuses a state directory that is a symlink, is owned by another user or
is writable by others.

Tables: `assessments`, `evidence`, `findings`, `snapshots`,
`snapshot_components`, `snapshot_items`, `comparisons`, `rule_versions`,
`reports`, `settings`. Visible IDs are sequential (`assessment-001`,
`snapshot-001`); snapshot names are unique.

Nothing is deleted automatically by default. Growth is bounded by a 2 GiB
database limit, at which new writes fail with instructions. Age and count
retention are opt-in. Deletion is explicit and refuses to remove a snapshot that
an assessment references unless the user also confirms removing that assessment.

## 12. CLI

The mission's commands, plus `snapshot delete`, `assessment delete`,
`history prune` and `config show`.
Global flags: `--json`, `--quiet`, `--verbose`, `--no-color`, `--config`,
`--state-dir`. `inspect` and `diff` save an assessment unless `--no-save`.

| Exit | Meaning |
|---|---|
| 0 | completed |
| 1 | operational error |
| 2 | incorrect usage |
| 3 | findings at or above `--fail-on LEVEL` |
| 4 | incomplete evidence, only with `--strict` (below) |
| 5 | named object not found |
| 130 | cancelled |

`--strict` counts evidence as incomplete when a requested component is
unavailable, a limit truncated the work, or coverage differs between the two
snapshots. Paths denied equally in both are reported but do not count, because an
unprivileged user can never read some system directories.

Results go to stdout; progress and warnings go to stderr. JSON has a top-level
`schema_version`. All artifact-controlled text is stripped of terminal control
and bidirectional characters before display.

Release builds always refuse to run as root (§17.4).

## 13. Local web workspace

`instra ui` binds `127.0.0.1:9877` (LocalOps uses 9876) and prints a one-time
URL. Non-loopback addresses are refused, with no override.

- **Session.** The URL holds a 256-bit token in its fragment, which browsers do
  not send in requests or referrers. The page exchanges it once, within 5
  minutes, for an `HttpOnly; SameSite=Strict` cookie. Sessions live in memory,
  idle out after 60 minutes and end with the process. No passphrase is stored.
- **Second secret.** Cookies are shared across ports on `127.0.0.1`, so another
  local server the user visits could receive the session cookie. The exchange
  therefore also returns a random request key, kept in `sessionStorage`, which *is*
  separated by port. Every data request, reads included, must send it in a header.
  A stolen cookie alone is useless. This key also serves as the CSRF token.
- **Requests.** Exact `Host` allowlist; `Origin`/`Sec-Fetch-Site` checks; the
  request-key header; 1 MiB JSON bodies; timeouts on every server
  phase; CSP without inline script; `nosniff`; `no-referrer`; no framing; no CORS.
- **Artifacts** are uploaded as a request body into a private 0700 temporary
  directory, deleted after inspection. The API never accepts a server path to
  inspect.
- **Long work** runs as jobs: `POST` returns a job ID, `GET /api/v1/jobs/{id}`
  reports progress, `DELETE` cancels. One snapshot and two inspections at a time.

API groups under `/api/v1`: `session`, `overview`, `inspections`, `snapshots`,
`comparisons`, `assessments`, `findings`, `rules`, `reports`, `settings`, `jobs`,
`doctor`. Lists use bounded cursor pagination.

**Interface.** Ten pages as specified. A left rail on wide screens becomes a
drawer on narrow ones. The visual idea is an evidence ledger: dense readable
tables, monospace for paths and source, and a detail panel that always shows the
source beside the claim. Each evidence class has a colour **and** a text label
and icon, so meaning never depends on colour. Fonts are system fonts; nothing is
fetched from the network. Charts are limited to findings by category and
assessments over time, drawn as accessible SVG without a chart library.

## 14. Reports

One report model renders to JSON, Markdown and HTML and contains every field
listed in the mission. HTML uses `html/template`, contains no script and carries
a restrictive CSP meta tag. Markdown escapes artifact text so it cannot create
links, images or HTML. Files are created 0600 and never overwrite without
`--force`. Every format opens with the scope and limitations.

Redaction runs before evidence is stored, so reports, logs and the database see
the same text: URL credentials, sensitive query parameters, authorisation
headers, password/token/key arguments and assignments, private-key blocks and
known token formats. It is best effort, and reports say so.

## 15. Technology

Checked against the Go proxy and npm registry on 2026-12-29. Host: Go 1.27.5,
Node 20.20.2, Kali 2026.4.

| Use | Choice | Reason |
|---|---|---|
| CLI | cobra 1.10.2 | specified |
| Shell AST | mvdan.cc/sh/v3 3.15.0 | specified; active |
| SQLite | modernc.org/sqlite 1.64.0 | no CGO, so one static binary with no glibc dependency |
| TOML | BurntSushi/toml 1.6.0 | same as LocalOps |
| YAML | go.yaml.in/yaml/v3 3.0.6 | maintained successor to gopkg.in/yaml.v3 |
| zstd, xz | klauspost/compress 1.21.0, ulikunitz/xz 0.5.18 | not in the standard library |
| Syscalls | golang.org/x/sys 0.51.0 | `openat`, `fstat` |
| HTTP | net/http | method and path patterns are built in |
| Frontend | React 19, Vite 8, Tailwind 4, react-router 7, lucide-react | current; react-router 8 needs Node 22 |
| Types | TypeScript 6.0 | typescript-eslint does not support 7 yet |
| Tests | Vitest 4, jsdom 29, Playwright 1.66 with system Chromium, axe | newest that support Node 20 |

Go module licences are confirmed during the dependency review, before release.

## 16. My calls

Not settled by the mission; correct any you disagree with.

1. **Licence: GPL-3.0-only**, matching LocalOps.
2. **Pure-Go SQLite** instead of LocalOps' CGO driver.
3. **One-time launch URL** instead of LocalOps' stored passphrase.
4. **Refuses root.** Snapshots therefore report root-only paths as denied.
5. **Uploads only** in the web workspace; no server-side path picker.
6. **No automatic deletion** by default; a size limit instead.
7. **Sensitive-path protection cannot be switched off**; some paths are
   metadata-only, others are excluded.
8. **`--for` targets** are added to snapshots so package comparisons are useful.
9. **amd64 is the verified release target**; arm64 is cross-compiled in CI but
   not claimed as tested.

Internal file layout, component composition and test helpers are left to the
implementer.

## 17. Approved amendments

Binding requirements from the owner's approval. Each has regression tests.

### 17.1 Artifact-derived snapshot scope

An artifact can *suggest* paths; only the user can *authorise* them.

1. Each path is decoded, must be absolute, and is cleaned textually. Root aliases
   (`/bin -> usr/bin`) are applied from a fixed list only. NUL, `..` and
   over-long paths are rejected.
2. Protected paths are checked before and after aliasing. Nothing overrides them.
3. **Boundary.** Targets under the approved roots, or under `/usr`, `/opt`, `/etc`
   and `/var/lib/systemd`, are accepted. Any other target (home, `/srv`, `/var`,
   `/root`, ...) is recorded as `not_authorized` and never touched unless the user
   passes `--approve-target PATH` or lists it in `snapshot.approved_targets`.
4. `instra snapshot scope --for X` previews accepted, unapproved, protected and
   rejected targets without touching the filesystem. The workspace shows the same
   preview before creation. At most 20,000 targets.
5. Targets get metadata only. They are hashed only if an approved root already
   covers them, or the user gives `--hash-targets`.
6. A target directory is recorded as itself and never listed.
7. Targets use the same `openat`/`O_NOFOLLOW` walk, filesystem-type and
   special-file rules as roots. A symlinked parent, other than a known root alias,
   makes the target unavailable.

Path protection recognises names, not contents. Names themselves can be private,
so every snapshot is treated as private data.

### 17.2 Snapshot correctness

- Coverage keeps **every** unreadable or skipped directory up to 20,000. Beyond
  that it sets `coverage_truncated`, and comparison then makes no absence claim in
  that component.
- A file's `size, mtime, ctime, inode` are compared before and after hashing. A
  mismatch is retried once, then recorded as `unstable` without a hash. A directory
  that changes while listed is marked unstable, which blocks absence claims in it.
- Each root records filesystem type and ID. If they differ between snapshots,
  another filesystem is mounted there: changes beneath it are `UNKNOWN`.
- Host and user contexts are compared as in §8.
- A snapshot is collected in memory (bounded by its entry limits) and written in
  one transaction. Cancellation or a crash leaves nothing behind.

### 17.3 Correlation semantics

Every operation has an *effect*: `create`, `modify`, `remove`, `mode`, `owner`,
`link`, `install`, `enable`, `repo`, `schedule`. A match needs the same subject
**and** a compatible effect; the same subject with an incompatible effect is
`conflicting`. A write is compatible with added or changed content; it says
nothing about mode. Confidence of a correlation is the lowest of its inputs, and
conditional or unresolved predictions never yield `not_observed` with high
confidence. A correlation is never input to another correlation.

### 17.4 Root

Release builds refuse to start with effective UID 0, and no flag changes that.
Only binaries compiled with the `instra_isolated_test` build tag can run as root,
and then only with `INSTRA_ISOLATED_TEST=1` set. Instra never calls `sudo`,
`pkexec` or similar.

### 17.5 Storage limits

| File | Limit | Mechanism |
|---|---|---|
| `instra.db` | 2 GiB (configurable) | `max_page_count` |
| Write-ahead log | about the largest transaction; truncated to 64 MiB after | `journal_size_limit`, checkpoints |
| Migration backup | one, at most the database size | `VACUUM INTO`; needs that much free space, plus 64 MiB |
| Upload directory | 1 GiB | counted before accepting a body |

Deletion gets a 64 MiB reserve above the database limit, so it works when the
limit is reached. Freed pages are returned with incremental vacuum. The last
migration backup is replaced only after the next one succeeds. `instra doctor`
runs an integrity check and explains restoration. The CLI and server share the
database through WAL, a 10 s busy timeout and `BEGIN IMMEDIATE`.

### 17.6 Sessions

The token exchange is an atomic compare-and-clear. Logout revokes a session. All
secrets live only in process memory, so a restart invalidates everything. Static
files and the exchange route are the only unauthenticated routes.

### 17.7 What limits guarantee

Size, entry, output, dictionary, depth and evidence limits are hard. **Time limits
are cooperative**: input readers and tree walks check them at most every 64 KiB of
input or 1 MiB of output, and tests measure the overrun on adversarial input. They
are not kernel-enforced, and documentation must not call them guaranteed.

### 17.8 Privacy and lossless names

- The raw bytes of a filename are needed for correct comparison. They are kept only
  in `snapshot_items` in the private database.
- Everything else (evidence, findings, API, CLI, logs, reports) gets a reversible
  escaped form that has also passed redaction. If redaction changes a name, the
  item is marked `redacted`; correct comparison is unaffected.
- Reports replace the home directory with `~` and omit host and user names unless
  `--include-host` is given.
- Redaction is best effort and is described that way everywhere.
