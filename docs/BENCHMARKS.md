# Benchmarks

Measured, not estimated. Run them yourself: `make build && make bench` (about one
minute), and `go test ./internal/bench -run '^$' -bench .` for the parsers alone.

- Machine: 11th Gen Intel(R) Core(TM) i7-11800H @ 2.30GHz, 16 threads, 23 GiB memory
- System: Kali GNU/Linux Rolling, kernel 7.1.5+kali-amd64, file system ext2/ext3
- Build: instra 1.0.0 (141411a2fe51, go1.27.5, linux/amd64). Later commits change only
  documentation.
- Date: 2026-12-30, load before the run: 7.34 10.10 11.13

**The machine was busy with other programs.** Everything ran slower than in the
measurement of 2026-12-29 (commit `2b7088e72c46`), including printing the version (4 ms
instead of 2 ms) and package inspection, whose code did not change. The two runs
therefore do not show how much slower the new script analyser is. The browser time and
the real-directory times below are from 2026-12-29 and were not repeated.

## Results

| Operation | Runs | Median | Fastest | Slowest | Peak memory |
|---|---:|---:|---:|---:|---:|
| Start and print the version | 20 | 4 ms | 3 ms | 5 ms | 21 MiB |
| Inspect a 4 KiB script | 20 | 10 ms | 8 ms | 10 ms | 25 MiB |
| Inspect a 1 MiB script (size limit) | 5 | 344 ms | 302 ms | 362 ms | 96 MiB |
| Inspect a package with 150 files | 20 | 10 ms | 9 ms | 15 ms | 24 MiB |
| Inspect a package with 100,000 files | 5 | 1096 ms | 1037 ms | 1143 ms | 109 MiB |
| Inspect a package with a 256 MiB random payload | 5 | 405 ms | 397 ms | 497 ms | 22 MiB |
| Inspect and store a 4 KiB script | 10 | 22 ms | 19 ms | 36 ms | 24 MiB |
| Snapshot of 10,000 files | 5 | 240 ms | 231 ms | 288 ms | 51 MiB |
| Snapshot of 100,000 files | 3 | 2563 ms | 2510 ms | 2732 ms | 177 MiB |
| Compare snapshots of 100,000 files with 3,000 changes | 5 | 930 ms | 855 ms | 950 ms | 49 MiB |
| Export that comparison as json | 5 | 170 ms | 160 ms | 190 ms | 63 MiB |
| Export that comparison as html | 5 | 237 ms | 209 ms | 246 ms | 61 MiB |
| Export that comparison as markdown | 5 | 228 ms | 213 ms | 271 ms | 60 MiB |

Database growth: 3.0 MiB for each snapshot of 10,000 files, 30.1 MiB for each of 100,000.

Workspace: ready 117 ms after start. Overview API: median 0.4 ms, slowest 1.1 ms of 50. Idle: 27712 kB resident, 0 ms of CPU time in 15 s.

The overview page was visible in Chromium 62 ms after navigation (median of 20;
45 to 73 ms), with three assessments and two snapshots.

## Hostile scripts

Scripts of 560 KiB to 1 MiB made to cost as much as possible, one run each on the same
build. No script may use more than about 10 s or 64 MiB of argument text; "partial"
means that a limit ended the analysis and that the result says so.

| Script | Time | Peak memory | Result |
|---|---:|---:|---|
| `sed` programs with 11 different delimiters | 7,125 ms | 31 MiB | complete |
| 19,000 `sed` commands that set a password | 2,143 ms | 40 MiB | complete |
| Nested `find -exec` with 17 directories each | 438 ms | 178 MiB | partial |
| Nested `find -exec` with 8 directories each | 288 ms | 134 MiB | partial |
| 25,000 definitions and 150,000 calls of a function | 272 ms | 122 MiB | complete |
| 340,000 uses of a 4 KiB variable | 207 ms | 172 MiB | partial |
| 30,000 different credentials | 82 ms | 47 MiB | complete |

Before the remediation, a script of 561 bytes ran for 120 s without a result, and the
variable example used about 1.5 GiB.

## Method

- Every row starts the real executable again, including opening the database.
  Time is wall-clock time; memory is the peak resident size from the kernel.
- Scripts repeat a block of nine typical installer lines. Packages contain small
  text files, gzip-compressed; the large one adds 256 MiB of random bytes.
- Snapshot trees contain files of one byte, so these rows measure file handling
  and storage, not reading.
- Files were written just before, so they come from the page cache.

## Real directories

A snapshot of `/usr/bin`, `/usr/sbin` and `/usr/lib/systemd` on the same machine
(5,875 files, 6.6 GB) took 42.5 s and 41.9 s, with about 7 s of processor time.
It reads every program to compute its checksum, and the disk was the limit: the
files did not fit into the free page cache. Expect a default snapshot to take
about as long as reading your installed programs once.

## Change found by measuring

Inspecting the package with 100,000 files first took 4,015 ms, and the 1 MiB
script 713 ms. Most of the time went into redaction patterns that could not
match. A literal check before each pattern brought this to 746 ms and 170 ms. The
output is identical (`TestLiteralCheckChangesNothing`, `FuzzRedact`).

## Targets for later versions

On comparable hardware, treat these as regressions: more than 10 ms for a 4 KiB
script, 1.5 s for a package with 100,000 files, 3 s for a snapshot of 100,000
small files, 1.5 s for the comparison above, 250 MiB of memory for any row.

## Limits of these numbers

One machine, one file system, generated data. No measurements on slow disks,
other distributions or with a database near its size limit.
