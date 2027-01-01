# Instra

**See what an installer could do before you run it, and what changed afterwards.**

Instra is a local tool for Linux. It reads shell installers and Debian packages
without running them, records read-only snapshots of your system, and compares
them. Everything stays on your computer.

![The Instra workspace with two assessments, their findings and two snapshots](docs/images/overview.png)

```console
$ instra inspect install.sh            # what could this script do?
$ instra snapshot create --name before --for assessment-001
$ sudo ./install.sh                    # your decision; Instra never does this
$ instra snapshot create --name after --for assessment-001
$ instra diff before after --against assessment-001
$ instra ui                            # the same, in a browser
```

![A comparison of two snapshots, related to the installer that was inspected before](docs/images/comparison.png)

## What you get

- **Evidence, not a verdict.** Every statement has a source line, a certainty and
  one of five classes: declared, predicted, observed, correlated or unknown.
- **Findings with reasons.** 25 readable rules say why something deserves a look,
  what to do next and when it is harmless. You can add your own.
- **Honest gaps.** What could not be read or resolved is reported as unknown. It
  is never treated as absent or unchanged.
- **Reports** in HTML, Markdown and JSON.
- **One executable.** No service, no account, no telemetry, no network access.

## What it cannot do

- It cannot tell you that software is safe. Static analysis can be evaded, and
  finding nothing proves nothing.
- It cannot show what caused a change. Snapshots only show that two moments differ.
- It does not need root and does not ask for it, so it cannot read files that only
  root can read. These show up as gaps.
- It removes credentials it recognises by name or form, not every secret. Treat
  its database and reports as private.
- V1 supports POSIX shell and Bash scripts and `.deb` packages, on Linux amd64.

## Install

Download the archive and `SHA256SUMS` from the
[releases page](https://github.com/n0bra1nce11/Instra/releases), then:

```console
$ sha256sum --check SHA256SUMS
$ tar -xzf instra_1.0.1_linux_amd64.tar.gz
$ install -D -m 0755 instra_1.0.1_linux_amd64/instra ~/.local/bin/instra
```

[docs/INSTALLATION.md](docs/INSTALLATION.md) covers building from source, updates
and removal.

## Documentation

| | |
|---|---|
| [Command line](docs/CLI.md) | commands, exit codes, configuration, custom rules |
| [Evidence](docs/EVIDENCE_SCHEMA.md) | what every field and class means |
| [Threat model](docs/THREAT_MODEL.md), [security review](docs/SECURITY_REVIEW.md), [audit](docs/INDEPENDENT_AUDIT.md) and [remediation](docs/REMEDIATION_REVIEW.md) | what Instra defends against, and what it does not |
| [Architecture](docs/ARCHITECTURE.md), [API](docs/API.md) | how it is built |
| [Benchmarks](docs/BENCHMARKS.md) | measured speed and memory use |
| [Testing](docs/TESTING.md), [contributing](CONTRIBUTING.md) | how to work on it |

## Licence

[GPL-3.0-only](LICENSE). Bundled software: [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
