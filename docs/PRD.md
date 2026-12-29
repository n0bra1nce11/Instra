# Instra V1 — Product Requirements

Consolidated from the owner's development mission (2026-12-29). Section numbers
match the mission, so "mission §N" elsewhere means section N here.

**§2–3 Purpose.** Help Linux users, developers, administrators and security
professionals answer: what is this software expected to do; what could its
installer do and with which privileges; what changed afterwards; do they agree?
Observed facts, predictions, declarations, correlations and unknowns stay
distinct. Absence of suspicious behaviour is never presented as safety.

**§4–5 Fixed decisions.** Name Instra; Go backend; React and strict TypeScript;
CLI plus local web workspace; CLI-first modular monolith; Kali and
Debian-based systems; local-first; open source; SQLite; one executable with the
frontend embedded.

**§6 Scope.** Shell analysis, Debian inspection, read-only snapshots, comparison,
correlation, assessments, history, CLI, workspace, reports. Installers,
maintainer scripts and user-supplied commands are never executed; the user
performs any installation.

**§7 Shell analysis.** AST-based, for Bash and POSIX. Detect file, directory and
removal operations; package installs; downloads; privilege requests; permission
and ownership changes; services; startup files; scheduled tasks; repositories;
environment access; dynamic commands; subprocesses; externally sourced scripts.
Each result has ID, category, file, line range, redacted excerpt, target,
certainty, explanation, security relevance and limitations. Nothing is fetched or
evaluated; the undeterminable is marked unresolved.

**§8 Debian packages.** Offline: name, version, architecture, description,
maintainer, dependencies, contents, paths, executables, configuration files,
maintainer scripts, modes, ownership, SHA-256 and archive metadata. Defend against
hostile archives. Metadata is a declaration, not proof of trust or authenticity.

**§9 Snapshots.** Configurable scope over file metadata, packages, systemd,
local sockets, repositories, scheduled tasks and startup files. Named, identified,
timestamped, cancellable, limited, with progress, per-component availability,
partial results and denied paths. No secrets or needless content. A non-loopback
binding is not confirmed external reachability.

**§10 Comparison.** Deterministic: files, hashes, modes, owners, links, packages,
versions, services, sockets and configuration. Records carry ID, category, object,
before/after, snapshot IDs, timestamps, evidence, availability and confidence.
Unavailable is not deleted; scope changes are not system changes.

**§11 Correlation.** Classes DECLARED, PREDICTED, OBSERVED, CORRELATED, UNKNOWN.
Outcomes: consistent, predicted but not observed, observed but unmatched,
insufficient evidence, incompatible scope. Never proof of causation.

**§12 Rules.** Declarative and extensible, with ID, title, category, level,
description, evidence, explanation, recommendation, false positives, confidence
and version. Initial categories:

1. privileged installer operations
2. shell startup modifications
3. background service registration
4. package repository modification
5. permission changes
6. unexpected executable installation
7. scheduled task registration
8. non-loopback socket bindings
9. unresolved dynamic behaviour
10. additional external downloads
11. undeclared or unmatched changes
12. incomplete or unavailable evidence

Routine administration is not called malicious. No misleading universal score.

**§13 Persistence.** Migrations, transactions, referential integrity, recovery,
retention, bounded growth, export, explicit deletion, private permissions,
traceable evidence. Not described as tamper-proof.

**§14 CLI.** `inspect`, `snapshot create|list|show`, `diff`, `history`,
`assessment show`, `rules list|validate`, `report export --format
json|html|markdown`, `ui`, `doctor`, `version`. Help, predictable exit codes, text
and JSON, quiet and verbose modes, cancellation, non-interactive use, optional
colour. Every analysis works without the web interface.

**§15 Workspace.** Overview, Inspect, Packages, Snapshots, Changes, Findings,
Assessments, Rules, Reports, Settings. Original, responsive, dark and light,
accessible, keyboard-usable; loading, empty, error and unavailable states;
uncertainty labels; confirmed deletion; search, filter and sort; report preview.
No dead controls, no fabricated data, no analysis logic in the frontend.

**§16 Reports.** JSON, HTML and Markdown with: assessment ID, date, Instra
version, operating system, artifact identity, checksum, scope, static results,
package metadata, comparison, correlation, findings, evidence, unavailable
information, limitations and summary. Untrusted values are encoded and sensitive
data minimised.

**§18 Security.** Unprivileged; loopback only; authenticated sessions; Host,
Origin and CSRF protection; input, archive, request and time limits; safe temporary
directories; no traversal, unsafe symlinks, command injection, XSS or SQL
injection; safe permissions; sanitised reports and logs; no telemetry; offline
operation; secure failure; no artifact execution.

**§19 Performance.** Measure, never invent: shell parsing throughput, package
inspection time, archive memory, snapshot time, database size, comparison time,
report time, dashboard load and idle resource use. Record hardware, OS, versions,
dataset, method and limitations. Set targets from the baseline.

**§20 Non-goals.** Installer execution, malware detonation, exploits, remote
scanning, privileged tracing, changes to host security, rollback, remediation, VM
orchestration, privileged agents, mandatory AI, cloud services, all package
formats.

**§23 Testing.** Static analysis, packages, snapshots, comparisons, rules,
application security and frontend, using harmless project fixtures and temporary
directories only.

**§25 Documentation.** CLAUDE, AGENTS, README, SECURITY, CONTRIBUTING, CHANGELOG,
HANDOVER; and in `docs/`: PRD, ARCHITECTURE, THREAT_MODEL, EVIDENCE_SCHEMA, API,
CLI, IMPLEMENTATION_PLAN, PROGRESS, DECISIONS, TESTING, BENCHMARKS, INSTALLATION,
SECURITY_REVIEW, ROADMAP, V1_ACCEPTANCE_REVIEW.

**§26–27 Authorisation.** Local commits are allowed. The owner must approve
elevated privileges, system packages, host or service changes, access to private
data, destructive operations, paid services, pushing and publishing.

## §28 Definition of done

- [ ] Shell inspection works for documented syntax; unresolved behaviour is clear.
- [ ] Debian inspection never executes contents; hostile archives stay in limits.
- [ ] Snapshots stay in scope; comparison handles incomplete evidence correctly.
- [ ] Evidence classes are distinct; correlation makes no causation claim.
- [ ] Rules work and are evidence-based.
- [ ] The CLI covers all core functions; the workspace shows real results.
- [ ] Authentication and local web controls are implemented.
- [ ] Reports export correctly; sensitive-data handling is reviewed.
- [ ] Tests pass; production builds succeed; installation steps are verified.
- [ ] Security review and measured benchmarks are documented.
- [ ] Known limitations are documented; no critical or high finding is open.
- [ ] No essential feature relies on simulated data.
