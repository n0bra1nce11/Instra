# Command line

`instra COMMAND --help` shows every option. These work with every command:

| Option | Meaning |
|---|---|
| `--json` | machine-readable output on standard output; messages go to standard error |
| `-q`, `--quiet` / `-v`, `--verbose` | less or more output |
| `--no-color` | no colour; `NO_COLOR` works too |
| `--config FILE`, `--state-dir DIR` | use other locations |

## Commands

| Command | Purpose |
|---|---|
| `inspect FILE` | analyse a shell script or `.deb` without running it. `--no-save` stores nothing |
| `snapshot scope` | show what a snapshot would record |
| `snapshot create --name NAME` | record it. `--for ID` adds the paths an artifact names; `--component`, `--root`, `--exclude`, `--approve-target` and `--hash-targets` change the scope |
| `snapshot list`, `show`, `delete` | manage snapshots. `show --items COMPONENT` lists what was recorded |
| `diff BEFORE AFTER` | compare snapshots. `--against ID` relates the changes to an artifact |
| `history`, `assessment show ID`, `assessment delete ID` | stored results |
| `history prune` | delete assessments beyond `--keep-last` that are also older than `--older-than-days`; try `--dry-run` |
| `report export ID --format FORMAT` | `json`, `html` or `markdown`; `--output FILE`, `--include-host` |
| `rules list`, `rules validate FILE` | the active rules; check your own |
| `ui` | start the web workspace on `127.0.0.1` |
| `config show`, `doctor`, `version` | settings, health check, build |

Deleting asks for confirmation. `--yes` answers it; without a terminal it is
required.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | done; findings alone do not change this |
| 1 | error |
| 2 | wrong usage |
| 3 | `--fail-on LEVEL` was set and a finding has that level or higher |
| 4 | `--strict` was set and evidence is incomplete; see below |
| 5 | the ID or name does not exist |
| 130 | cancelled |

If both conditions apply, the status is 3.

For an inspection, "incomplete" covers everything Instra did not understand, not
only syntax errors: code that is only known at run time, other scripts and programs
that would run, unknown targets, unusual uses of a known tool, and limits. The
output lists the reasons under "Incomplete evidence". Most real installers run
something that is not part of the script, so `--strict` reports most of them. A
status of 0 never means that an installer is safe.

## Limits of an inspection

Each script has 10 seconds and fixed limits for commands, argument text and results.
At a limit, Instra keeps what it found, says which limit it reached, and marks the
assessment as incomplete. `inspect.max_seconds` limits the whole inspection, such as
a package with all its scripts; when that is reached, there is no result. Cancelling
gives no result either.

## Configuration

`~/.config/instra/config.toml` is optional. Unknown settings are errors. In
`[snapshot]`, `0` means the built-in limit. In `[inspect]`, `max_mib` and
`idle_minutes`, the value must be at least 1 (`max_mib`: 16).

```toml
[storage]
max_mib = 2048          # size limit of the database
keep_last = 0           # defaults for "history prune"; nothing is deleted by itself
max_age_days = 0

[snapshot]
components = ["filesystem", "packages", "services", "sockets", "config"]
roots = ["/etc", "/usr/local"]   # instead of the default directories
exclude = []
approved_targets = []   # further places where paths named by an artifact may be recorded
hash_targets = false
max_entries = 0         # 250,000
max_depth = 0           # 32
max_file_hash_mib = 0   # 256; larger files are recorded without a checksum
max_total_hash_mib = 0  # 12,288
max_seconds = 0         # 300

[inspect]
max_package_mib = 512
max_unpacked_mib = 4096
max_entries = 200000
max_seconds = 120

[rules]
files = ["/home/me/my-rules.yaml"]

[ui]
address = "127.0.0.1:9877"
idle_minutes = 60
```

Some private locations, such as `~/.ssh` and `~/.gnupg`, are never read, whatever
the configuration says.

## Custom rules

```yaml
schema: 1
rules:
  - id: MY-OPT-001
    version: 1
    title: Something is written below /opt
    category: my-rules
    level: info            # info, review or issue
    confidence: high       # high, medium or low
    match:
      all:
        - {field: category, equals: file.write}
        - {field: subject.value, prefix: /opt/}
    explanation: The installer could write below /opt.
    recommendation: Check whether you expect this.
    false_positives: Normal for self-contained software.
```

Combine conditions with `all`, `any` and `not`. A comparison names a `field` and
one of `equals`, `in`, `prefix`, `glob`, `regex` (RE2) or `exists`. Fields are
those of [evidence](EVIDENCE_SCHEMA.md). Rules cannot run code or read files.
`instra rules validate FILE` reports problems with line numbers.
