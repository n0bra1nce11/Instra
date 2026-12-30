# Benchmarks

Measured, not estimated. Run them yourself: `make build && make bench` (about one
minute), and `go test ./internal/bench -run '^$' -bench .` for the parsers alone.

- Machine: 11th Gen Intel(R) Core(TM) i7-11800H @ 2.30GHz, 16 threads, 23 GiB memory
- System: Kali GNU/Linux Rolling, kernel 7.1.5+kali-amd64, file system ext2/ext3
- Build: instra 1.0.0 (2b7088e72c46, go1.27.5, linux/amd64), go1.27.5
- Date: 2026-12-29, load before the run: 1.66 1.75 2.34

The machine was in normal use. Later commits change only documentation. The
browser time and the real-directory times below were measured shortly before, on
a build from uncommitted changes, and were not repeated.

## Results

| Operation | Runs | Median | Fastest | Slowest | Peak memory |
|---|---:|---:|---:|---:|---:|
| Start and print the version | 20 | 2 ms | 2 ms | 3 ms | 15 MiB |
| Inspect a 4 KiB script | 20 | 6 ms | 5 ms | 7 ms | 22 MiB |
| Inspect a 1 MiB script (size limit) | 5 | 170 ms | 166 ms | 173 ms | 94 MiB |
| Inspect a package with 150 files | 20 | 5 ms | 5 ms | 6 ms | 18 MiB |
| Inspect a package with 100,000 files | 5 | 746 ms | 715 ms | 748 ms | 115 MiB |
| Inspect a package with a 256 MiB random payload | 5 | 337 ms | 333 ms | 341 ms | 18 MiB |
| Inspect and store a 4 KiB script | 10 | 12 ms | 11 ms | 26 ms | 24 MiB |
| Snapshot of 10,000 files | 5 | 173 ms | 166 ms | 187 ms | 46 MiB |
| Snapshot of 100,000 files | 3 | 1565 ms | 1533 ms | 1569 ms | 215 MiB |
| Compare snapshots of 100,000 files with 3,000 changes | 5 | 810 ms | 756 ms | 838 ms | 47 MiB |
| Export that comparison as json | 5 | 122 ms | 118 ms | 130 ms | 63 MiB |
| Export that comparison as html | 5 | 145 ms | 138 ms | 146 ms | 61 MiB |
| Export that comparison as markdown | 5 | 144 ms | 134 ms | 170 ms | 61 MiB |

Database growth: 3.0 MiB for each snapshot of 10,000 files, 30.1 MiB for each of 100,000.

Workspace: ready 8 ms after start. Overview API: median 0.4 ms, slowest 1.1 ms of 50. Idle: 24224 kB resident, 0 ms of CPU time in 15 s.

The overview page was visible in Chromium 62 ms after navigation (median of 20;
45 to 73 ms), with three assessments and two snapshots.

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
match. A literal check before each pattern brought this to about the values above. The
output is identical (`TestLiteralCheckChangesNothing`, `FuzzRedact`).

## Targets for later versions

On comparable hardware, treat these as regressions: more than 10 ms for a 4 KiB
script, 1.5 s for a package with 100,000 files, 3 s for a snapshot of 100,000
small files, 1.5 s for the comparison above, 250 MiB of memory for any row.

## Limits of these numbers

One machine, one file system, generated data. No measurements on slow disks,
other distributions or with a database near its size limit.
