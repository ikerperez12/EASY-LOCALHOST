# Easy Localhost v4.0.0 Wave 3 benchmarks

## Reproduction

The comparison ran on December 7, 2026 on Windows 11 Home 10.0.26200, an AMD Ryzen 7 7735HS with 16 logical processors, and a 1920 × 1080 desktop. The Rust executable used the locked release profile with rustc 1.100.1. The Python baseline used Python 3.14.0 and psutil 7.2.1. The Python files under `src/` match the `v3.0.4` tag byte for byte.

```powershell
git diff --exit-code v3.0.4 -- src
cargo build --release --locked
python scripts/benchmark-wave3.py
cargo bench -p easy-monitor --locked
```

The comparison script alternates run order between the Python baseline and Rust. Each scan starts a fresh process. The script captures each executable's reported scan time, subprocess wall time, and discovered port range. All scenarios include the host's ambient listeners. The load uses ephemeral loopback ports and the HTTP, immediate-close TCP, and silent-listener proportions from the [v3.0.4 baseline](benchmarks-baseline-v3.0.4.md). Four threads cycle listeners during the churn scenario, with the achieved cycle count recorded in the results. Twelve samples per version and workload produce the reported p50 and inclusive p95.

The GUI comparison has three fresh processes per version under ambient load. The startup timer stops when Win32 first reports a visible window with the app title. Memory is sampled four seconds later and reported as USS, Private Bytes, and RSS in MiB. CPU is sampled over the next seven seconds with 100% representing one logical core. Both applications use their default visible refresh schedule. The Python GUI runs directly from source, as in the v3.0.4 baseline.

## Paired scan results

| Workload | Ports seen per scan | v3.0.4 scan p50 / p95 (ms) | v4.0.0 scan p50 / p95 (ms) | v3.0.4 process wall p50 / p95 (ms) | v4.0.0 process wall p50 / p95 (ms) |
|---|---:|---:|---:|---:|---:|
| Ambient only | 56 | 641.2 / 688.2 | 864.5 / 916.2 | 857.1 / 929.1 | 877.9 / 987.9 |
| 8 listeners | 64 | 655.0 / 705.9 | 894.5 / 931.2 | 857.3 / 981.7 | 911.2 / 945.7 |
| 50 steady listeners | 106 | 704.7 / 777.5 | 873.0 / 947.7 | 924.7 / 1032.3 | 888.0 / 966.1 |
| 50 listeners, 10 silent | 106 | 710.4 / 728.1 | 892.5 / 997.5 | 914.9 / 973.9 | 907.0 / 1011.7 |
| 50 listeners with churn | 106–110 | 773.7 / 821.3 | 905.0 / 1006.7 | 981.1 / 1121.8 | 921.9 / 1025.4 |

The churn workers completed 30,748 open/listen/close cycles across both implementations. The first Wave 3 run used a Rust default of 8 concurrent probes and an 800 ms deadline. Matching Python's budget of 24 concurrent probes and 450 ms reduced Rust's median scan from 2,855.5 to 892.5 ms in the silent-listener scenario. The final Rust scan timed internally was slower in all five workloads. The Rust process had a lower median wall time in the three 50-listener workloads.

## Paired desktop results

| Metric | v3.0.4 p50 / p95 | v4.0.0 p50 / p95 |
|---|---:|---:|
| Time to visible window (ms) | 547.4 / 561.4 | 319.8 / 542.0 |
| USS (MiB) | 43.75 / 44.73 | 59.66 / 59.74 |
| Private Bytes (MiB) | 47.27 / 48.25 | 92.86 / 92.86 |
| RSS (MiB) | 66.24 / 67.24 | 95.23 / 95.31 |
| CPU during visible auto-refresh (% of one logical core) | 6.2 / 7.5 | 4.9 / 5.1 |

The Rust desktop reached a visible window about 42% sooner at p50 and used more memory on all three counters. The CPU sample reflects different default scan schedules. M4 performance sign-off remains open on scan latency and desktop memory. This run measures full-host fresh scans and first window visibility. Warm isolated scan percentiles and the first rendered scan remain separate measurements for a full replication of the baseline.

## Criterion component timings

Criterion ran in the Wave 3 verification worktree using the release profile. The table shows Criterion's central time estimate for each measured component. These workloads measure individual operations and do not provide end-to-end Python speedup ratios.

| Component | Time |
|---|---:|
| Correlate 50 ports to processes | 3.049 ms |
| Resolve 8 projects without a warm cache | 403.520 ms |
| Resolve 8 ports from cache | 5.600 µs |
| Resolve 50 ports from cache | 42.301 µs |
| Read the live Win32 TCP table | 402.930 µs |
| Probe 8 local listeners | 1.532 ms |
| Probe 50 local listeners | 3.534 ms |
| Fingerprint 50 processes | 1.318 ms |
| Evaluate orphans across 50 processes | 1.418 ms |
| Attribute memory across 50 processes | 13.437 µs |
