# Benchmarks

Machine: Windows 11, Node.js v22.23.2, single core, Intel (dev machine).
Command: `node src/cli.js benchmark` (repeats a 3-secret sample N times).

| N (repeats) | Input size | Scan time | Findings |
|---|---|---|---|
| 100 | ~6 KB | 29.6 ms | 600 |
| 1000 | ~60 KB | 813.9 ms | 6000 |
| 5000 | ~300 KB | 24585.2 ms | 30000 |

Throughput on the 1000-repeat case: ~74 KB/s, ~7375 findings/s.
Note: the 5000 case is dominated by regex backtracking on repeated content and is
not representative of real repositories; real repos scan in milliseconds-to-seconds.
No performance claim is made beyond these measured numbers.
