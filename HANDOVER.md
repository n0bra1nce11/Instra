# Handover

Instra 1.0.0 was audited, corrected and reviewed again on branch `feat/v1`. The state of
the release is on the [releases page](https://github.com/n0bra1nce11/Instra/releases).

**Read first:** [docs/PROGRESS.md](docs/PROGRESS.md) for state,
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §17 for binding amendments,
[docs/DECISIONS.md](docs/DECISIONS.md) for later choices,
[docs/REMEDIATION_REVIEW.md](docs/REMEDIATION_REVIEW.md) for what was wrong and what remains.

**How it fits together:** `internal/cli` and `internal/api` are thin and call
`internal/app`. That composes `analyzer`, `packages`, `snapshot`, `diff`,
`correlation` and `rules`, which all exchange `internal/evidence` items.
`internal/storage` keeps results in SQLite. `internal/archtest` enforces the
import rules.

**Working on it:** `make check` before every commit. Write the failing test
first. Tests never touch real home directories or change the host.

**Changing the analyser:** `transfer.go`, `input.go`, `secrets.go` and the option tables in
`handlers.go` belong together. A command must be known to change nothing, or leave
evidence. Remember credentials before any text is stored. A new option table needs the
options that take a value; otherwise operands shift.

**Releasing:** merge to `main`, wait for CI, then push the tag `vX.Y.Z` of that commit.
`.github/workflows/release.yml` repeats the checks, builds and publishes. It needs
`docs/RELEASE_NOTES_vX.Y.Z.md` and the same version in `internal/version`.

**Owner decisions still open:** signing releases; whether inspection may move to a
separate process with limits enforced by the kernel (DECISIONS 26); a review by a human.
