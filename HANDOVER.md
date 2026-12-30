# Handover

Instra 1.0.0 is complete as a local release candidate on branch `feat/v1`.
Nothing has been pushed, tagged or published.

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

**Next:** the held analyser findings in `docs/PROGRESS.md`. They come first in
any further work.

**Owner decisions still needed:** whether the held analyser inputs may be run
as tests; pushing, tagging and publishing.
