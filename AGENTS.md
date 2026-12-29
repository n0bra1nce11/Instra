# Instra — agent instructions

Local-first Linux installation auditing: Go CLI + embedded React workspace.

Start with [HANDOVER.md](HANDOVER.md) and [docs/PROGRESS.md](docs/PROGRESS.md).
Requirements: `docs/PRD.md`. Design: `docs/ARCHITECTURE.md` (§17 prevails).
Tasks: `docs/IMPLEMENTATION_PLAN.md`. Decisions: `docs/DECISIONS.md`.

## Rules that must not be broken

- Never execute, source, fetch or unpack anything from an inspected artifact.
- The only subprocess is `/usr/bin/systemctl` with fixed arguments, in `internal/platform`.
- Never call software safe. No overall score. No causation claims.
- Missing evidence is `UNKNOWN`, never "removed", "absent" or "unchanged".
- Redact before storing, logging or exporting. State is 0700/0600.
- No root, no sudo, no telemetry, no network access at run time.
- Tests use fixtures and temporary directories only.
- Do not push, tag or publish. Local commits only.

## Commands

- `make check` — format, vet, tests, race, frontend checks (parallel).
- `make e2e` — Playwright against a disposable instance.
- `make build` — `bin/instra` with embedded frontend.

Test first; every fix gets a regression test. Update PROGRESS and HANDOVER at checkpoints.
