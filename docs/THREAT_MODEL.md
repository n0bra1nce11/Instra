# Instra V1 — Threat Model

Status: approved with amendments (2026-12-29). Controls are design commitments
until [SECURITY_REVIEW.md](SECURITY_REVIEW.md) records how each was verified.

## Assets

The user's files and account; the integrity of the host; metadata in Instra's
database and reports; the user's trust in Instra's conclusions.

## Trust boundaries

1. **Inspected artifact -> Instra.** Every byte, name and field is hostile.
2. **Host state -> collectors.** Paths can change during collection and may be
   named or created by other users.
3. **Browser -> loopback API.** Any website and any local account can attempt to
   reach the port.
4. **Rule and configuration files -> engine.** User-supplied, possibly copied
   from elsewhere.
5. **Instra -> exported report.** The report may be opened or shared elsewhere.
6. **Dependencies -> binary.**

## Assumptions

The kernel, the user's own account and the browser are not already compromised.
A process running as the same user can read Instra's state; Instra cannot
defend against that. The database is ordinary local storage, not tamper-proof.

## Threats and controls

| ID | Threat | Controls | Residual risk |
|---|---|---|---|
| T1 | A malicious script gets executed during analysis | AST only; no `interp`/`expand`; no artifact-derived subprocess arguments; import and canary tests | Parser defects |
| T2 | A script hides behaviour from static analysis | Unresolved constructs become evidence and a finding; no command is dropped silently; coverage and limitations always shown | **High by nature:** static analysis can be evaded |
| T3 | Deep nesting exhausts the parser stack, which Go cannot recover from | 1 MiB limit; the parser's own 10,000-level cap, tested with a 256 MiB stack; 3-level limit on nested `sh -c`; budgets for time, commands, argument text and results | Unknown pathological grammar; budgets are cooperative |
| T4 | A malformed `.deb` crashes or confuses the parser | Strict member order and sizes; bounded reads; fuzz tests for `ar`, control and status parsers | Decoder defects |
| T5 | Archive traversal, or link abuse | Nothing is extracted; unsafe names and links are reported | None known by design |
| T6 | Decompression bomb | Limits on output, entries, dictionary size and time, checked while streaming | CPU use up to the time limit |
| T7 | An artifact changes between hashing and parsing | One descriptor; `fstat` before and after; change is an error | A writer that restores size and timestamps |
| T8 | A symlink race redirects a snapshot | `openat` + `O_NOFOLLOW` per component; same-device rule; `fstat` before reading | Files may change after being read |
| T9 | FIFOs or devices hang collection | `O_NONBLOCK`; regular files only; deadlines | None known |
| T10 | Sensitive files are exposed | Fixed metadata-only and excluded paths; contents never stored; credentials recognised by the variable or option that holds them, then by pattern, before storage; 0600/0700 | Paths can be sensitive; redaction is best effort |
| T11 | Hostile names inject terminal escapes, HTML, Markdown or SQL | One sanitiser for terminals; `html/template`; React escaping, no raw HTML; Markdown escaping; parameterised SQL | Unusual renderers |
| T12 | A website reaches the API (CSRF, DNS rebinding) | Exact Host list; Origin and Fetch-Metadata checks; Strict cookie; request-key header; no CORS | Browser defects |
| T13 | Another local user reaches the API, or captures the cookie through their own `127.0.0.1` server | Single-use launch token; cookie **and** port-scoped request key on every data route; rate-limited exchange | Same-user processes can read the terminal or memory |
| T14 | Upload or request exhaustion | Body, header, job and time limits; private temporary directory cleaned at exit and start | A signed-in user can fill allowed quotas |
| T15 | Hostile custom rules | Declarative operators; RE2; size and YAML alias limits; no code or file access | Misleading rule text |
| T16 | Database corruption or tampered state | Transactions; WAL; migration backup; integrity check in `doctor`; ownership checks | Disk failure; same-user edits |
| T17 | A subprocess is hijacked | Only `/usr/bin/systemctl`, absolute path, fixed arguments, environment limited to a validated `XDG_RUNTIME_DIR`, output and time limits | A compromised host binary |
| T18 | Dependency compromise | Few pinned dependencies; `go.sum` and lockfile; `govulncheck` and `npm audit`; SHA-pinned CI actions with read-only tokens | Undisclosed compromise |
| T19 | **Misleading conclusions** | Class and certainty on all evidence; no score; no safety claims (tested wording); unavailable is never "removed"; causation statement | Readers may still over-trust results |
| T21 | A hostile artifact steers a snapshot towards private files | Declared paths are only candidates: normalised, protected-path checks, boundary approval, preview; metadata only, never recursive | A user can approve a harmful path |
| T22 | An incomplete or unstable snapshot yields false "removed" or "unchanged" claims | Complete denied-directory list or an explicit "truncated" flag; stable-read check; per-root filesystem identity | A change that restores all metadata during a read |
| T23 | Storage exhaustion blocks recovery | Page cap, journal cap, free-space check, deletion reserve | A full disk caused by others |
| T20 | A shared report leaks host details | Hostname and username omitted unless requested; home shown as `~`; preview before export | Paths may identify projects |

## Accepted limitations

- Changes made and undone between snapshots are invisible.
- A rootkit or altered kernel can lie to collectors.
- Paths outside scope, and root-only paths, are not observed.
- Path-based protection knows names, not contents: a secret stored under an
  unrecognised name inside an approved root is hashed, and its name recorded.
- Processing limits are cooperative: they are checked between bounded steps, not
  enforced by the kernel. See ARCHITECTURE §17.7.
- A compromised browser, a browser extension, or any process running as the same
  user can act as the user. Instra cannot prevent that.
- Package signatures and publisher identity are not verified.
