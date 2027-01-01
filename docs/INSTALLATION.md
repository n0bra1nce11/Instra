# Installation

Instra is one executable for Linux on amd64. It needs no root, service or
runtime. Snapshots of packages need a dpkg-based system; snapshots of services
need systemd. Without them, these parts are reported as unavailable.

## From a release archive

Download `instra_1.0.1_linux_amd64.tar.gz` and `SHA256SUMS` from the
[releases page](https://github.com/n0bra1nce11/Instra/releases) into one directory.

```console
$ sha256sum --check SHA256SUMS
$ tar -xzf instra_1.0.1_linux_amd64.tar.gz
$ install -D -m 0755 instra_1.0.1_linux_amd64/instra ~/.local/bin/instra
$ instra doctor
```

The checksum detects a damaged download. It does not prove who built the file:
releases are not signed yet. If the shell cannot find `instra`, add
`~/.local/bin` to your `PATH`.

## From source

You need Git, Make, Go 1.26 or newer and Node.js 20.19 or newer.

```console
$ git clone https://github.com/n0bra1nce11/Instra && cd Instra
$ (cd web && npm ci)
$ make build
$ install -D -m 0755 bin/instra ~/.local/bin/instra
```

`make release` builds the archive. The same commit, Go version and Node packages
give the same bytes.

## Files

| Path | Content |
|---|---|
| `~/.local/state/instra/` | database and temporary uploads, private to you |
| `~/.config/instra/config.toml` | optional settings; see [CLI.md](CLI.md) |

`XDG_STATE_HOME`, `XDG_CONFIG_HOME`, `--state-dir` and `--config` change these.

## Update and remove

To update, stop `instra ui` and replace the executable. A newer version migrates
the database and keeps a backup beside it. An older version refuses a newer
database.

To remove Instra and **all** recorded data:

```console
$ rm ~/.local/bin/instra
$ rm -r ~/.local/state/instra
$ rm -rf ~/.config/instra
```
