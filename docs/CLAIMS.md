# Claims ledger

Every number the project publishes (README, BENCHMARKS, DESIGN, the write-up, any resume line) has a row here with
the file it comes from and the command that extracts it. `scripts/check-claims.sh` fails if a `[measured:C-xxx]`
marker has no row, if a row marked VERIFIED has no source file, or if a source file is not from a run that was valid
(a local, shape-only run can never make a row VERIFIED).

| Claim | Text | Source | Status |
|---|---|---|---|
| C-001 | request-path p99 added latency at W1 on the rig | bench/results/<rig-run>/summary.json | OPEN: rig |
| C-002 | stream per-event p99 added latency at W1 on the rig | bench/results/<rig-run>/summary.json | OPEN: rig |
| C-003 | 20 K req/s with streaming responses; the knee | bench/results/<rig-run>/summary.json | OPEN: rig |
| C-004 | 1 M lineage events/s into ClickHouse for 10 minutes, 0 dropped | bench/results/<rig-run>/lineage/summary.json | OPEN: rig (a local null-sink run is shape-only) |
| C-005 | per-class precision and recall on the frozen test split | eval/results/test-*.json | OPEN until the final run (see eval/test_runs.log) |
| C-006 | fuzz campaign: targets, minutes, crashers found and fixed | bench/fuzz/<date>-p3/summary.txt | PARTIAL: 10 minutes per target here; the plan asks for at least 30 minutes on the rig |
| C-007 | zero leaked, zero altered at 100 K streams per protocol with the full cascade | bench/results/p3-*/ | see docs/phases/P3.md for the run that was made |
| C-008 | chunk invariance: 275 goldens, 10,798 two-way cuts, 191,875 three-way cuts, 4 properties x 100,000 cases | docs/phases/P2.md | VERIFIED (local, deterministic; reproduces with `go test ./internal/detect`) |

A row is VERIFIED only for a deterministic result that anyone can reproduce locally. Anything timing-dependent
is OPEN until it has been measured on the rig.
