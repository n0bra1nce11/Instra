# Instra 1.0.0

*Release candidate. Not published.*

The first version of Instra: inspect a shell installer or Debian package without
running it, record what your system looks like before and after, and see how the
two relate.

- Script inspection with source lines, for POSIX shell and Bash.
- Package inspection: metadata, dependencies, files, maintainer scripts.
- Read-only snapshots of files, packages, services, sockets and startup files.
- Comparison that says "unknown" when evidence is missing.
- 25 rules, and your own.
- Reports in HTML, Markdown and JSON.
- A web workspace on `127.0.0.1`, with a one-time sign-in link.

## Know before you use it

- No result means that software is safe. Scripts can hide behaviour.
- A default snapshot reads your installed programs to compute checksums. That
  can take a minute.
- Files that only root can read appear as gaps.
- Releases are not signed. The checksum only detects damage.
- Twelve suspected weaknesses of the script analyser are documented but neither
  confirmed nor fixed: [PROGRESS.md](PROGRESS.md).
- Tested on one Kali Linux system with Chromium.

Installation: [INSTALLATION.md](INSTALLATION.md).
