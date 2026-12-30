# Security policy

## Reporting

Please report vulnerabilities privately through the repository's **Security**
tab ("Report a vulnerability"). Do not open a public issue. Use harmless
examples; never attach real secrets, databases, snapshots or malware.

Only the latest release receives fixes.

## What Instra protects against

Instra treats inspected files, file names, package metadata, custom rules and
browser requests as hostile. It never runs, sources, downloads or unpacks an
inspected artifact. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## What it cannot do

- Static analysis can be evaded. Finding nothing does not mean software is safe.
- A process running as your user can read or change Instra's data.
- Time and memory limits are checked by Instra itself, not enforced by the kernel.
- Deleting an assessment overwrites it in the database, but backups and drives can
  keep copies.
- A compromised kernel or browser defeats Instra.
- Redaction knows common names and formats of secrets, not every secret. Snapshots and reports
  list file names: treat them as private.
