# Changelog

## 1.0.1

- The workspace says that a file is over the size limit, and how to raise it, instead of
  "Instra is not answering".
- Packages compressed with xz are inspected faster: a package of 513 MiB took 47 s instead
  of 210 s. The file was read one byte at a time.
- New pictures in the README.

## 1.0.0

First release.

- Static inspection of shell scripts and Debian packages, without running or
  unpacking them.
- Read-only system snapshots with explicit scope and availability.
- Snapshot comparison, and correlation with an inspected artifact.
- Declarative rules, with support for custom rule files.
- Reports in JSON, HTML and Markdown.
- Command line and local web workspace in one executable.

Compared with the development builds before this release:

- The script analyser was largely rewritten after an audit; see
  [docs/REMEDIATION_REVIEW.md](docs/REMEDIATION_REVIEW.md).
- Assessments say how much of a script was understood, and `--strict` uses it.
- Assessments made with development builds can contain credentials from inspected
  scripts. They are not changed; the remediation review says what to do.
- Deleted data is overwritten in the database.
