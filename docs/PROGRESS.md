# Progress

Updated 2026-12-29. Branch `feat/v1`; local commits only.

| Task | State | Evidence |
|---|---|---|
| 1 Repository, instructions, build | done | `make check` |
| 2 Evidence model, sanitising | done | unit and fuzz tests |
| 3 Configuration, logging, storage | done | includes two-process and size-limit tests |
| 4–5 Shell analysis | done | `FuzzAnalyze` 866,812 executions, no crash |
| 6 Debian packages | done | `FuzzInspect` 1.2 M executions, no crash; fixtures cross-checked with `dpkg-deb` |
| 7 Inspection commands | done | `internal/cli` |
| 8–9 Snapshots | done | includes a read-only run on the development host |
| 10 Comparison | done | 200,000 items a side with bounded heap |
| 11 Correlation | done | |
| 12 Rules | done | 24 rules, each with a match and a near miss |
| 13 Comparison command, reports, doctor | done | |
| Review gates A and B | open | |
| 14–19 Web workspace | open | |
| 20 Benchmarks | open | |
| 21 Security and dependency review | open | |
| 22 Packaging and acceptance | open | |
