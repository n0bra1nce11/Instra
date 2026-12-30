# Contributing

Instra needs Go 1.26 or later and Node.js 20.19 or later.

```sh
cd web && npm ci && cd ..
make check
make build
```

- Write a failing test first. Every fix needs a regression test.
- Fixtures must be harmless and small. Never add real malware, credentials or
  personal data.
- Tests must not change the host or read real home directories.
- Never run, source, fetch or unpack an inspected artifact, not even in a test.
- Do not describe software as safe, and do not add a score.
- Missing evidence is `UNKNOWN`, never "removed" or "unchanged".
- New dependencies need a reason and a GPLv3-compatible licence.

By contributing you agree to license your work under GPL-3.0-only.
