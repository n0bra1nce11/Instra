The first release of Instra: inspect a shell installer or Debian package without
running it, record what your system looks like before and after, and see how the
two relate.

- Script inspection with source lines, for POSIX shell and Bash.
- Package inspection: metadata, dependencies, files, maintainer scripts.
- Read-only snapshots of files, packages, services, sockets and startup files.
- Comparison that says "unknown" when evidence is missing.
- 25 rules, and your own.
- Reports in HTML, Markdown and JSON.
- A web workspace on `127.0.0.1`, with a one-time sign-in link.

## Install

Linux on amd64. Download both files below into one directory, then:

```console
$ sha256sum --check SHA256SUMS
$ tar -xzf instra_1.0.0_linux_amd64.tar.gz
$ install -D -m 0755 instra_1.0.0_linux_amd64/instra ~/.local/bin/instra
$ instra doctor
```

## Know before you use it

- No result means that software is safe. Scripts can hide behaviour.
- Most real installers run something that Instra cannot analyse. It says so, and
  `--strict` reports it.
- A default snapshot reads your installed programs to compute checksums. That can
  take a minute.
- Files that only root can read appear as gaps.
- Instra removes credentials it recognises by name or form, not every secret. Treat
  its database and reports as private.
- Releases are not signed. The checksum detects damage; it does not prove who built
  the file.
- Tested on Kali Linux and on GitHub's Ubuntu 24.04 machines, with Chromium. AI agents
  audited and reviewed the code; no human has reviewed it.

**If you used a development build:** its assessments can contain credentials from
inspected scripts. Instra does not change them. See
[what to do](https://github.com/n0bra1nce11/Instra/blob/v1.0.0/docs/REMEDIATION_REVIEW.md#older-assessments-and-credentials).

[Installation](https://github.com/n0bra1nce11/Instra/blob/v1.0.0/docs/INSTALLATION.md) ·
[Commands](https://github.com/n0bra1nce11/Instra/blob/v1.0.0/docs/CLI.md) ·
[Threat model](https://github.com/n0bra1nce11/Instra/blob/v1.0.0/docs/THREAT_MODEL.md) ·
[Audit](https://github.com/n0bra1nce11/Instra/blob/v1.0.0/docs/INDEPENDENT_AUDIT.md) and
[remediation](https://github.com/n0bra1nce11/Instra/blob/v1.0.0/docs/REMEDIATION_REVIEW.md)
