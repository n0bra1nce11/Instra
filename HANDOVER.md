# Handover

Instra V1 is being built on branch `feat/v1`. Nothing has been pushed.

**Read first:** [docs/PROGRESS.md](docs/PROGRESS.md) for state,
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §17 for binding amendments,
[docs/DECISIONS.md](docs/DECISIONS.md) for later choices.

**How it fits together:** `internal/cli` and `internal/api` are thin and call
`internal/app`. That composes `analyzer`, `packages`, `snapshot`, `diff`,
`correlation` and `rules`, which all exchange `internal/evidence` items.
`internal/storage` keeps results in SQLite. `internal/archtest` enforces the
import rules.

**Working on it:** `make check` before every commit. Write the failing test
first. Tests never touch real home directories or change the host.

**Next:** see the first open row in `docs/PROGRESS.md`.

**Owner decisions still needed:** pushing, tagging and publishing.
