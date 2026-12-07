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

The Rust desktop reached a visible window about 42% sooner at p50 and used more memory on all three counters. The CPU sample reflects different default scan schedules. At the end of Wave 3, scan latency and desktop memory both remained open for M4. This run measures full-host fresh scans and first window visibility. Warm isolated scan percentiles and the first rendered scan remain separate measurements for a full replication of the baseline.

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

## M4 follow-up against the Wave 3 build

The follow-up paired Python v3.0.4, the Wave 3 Rust build at `8888cc2`, and the follow-up Rust build on the same host. Both Rust binaries used Rust 1.100.1. The script rotates the order of the three versions, with nine fresh scans per version and workload and three desktop launches per version.

```powershell
python scripts/benchmark-wave3.py --scan-trials 9 --gui-trials 3 --compare-rust-dir path/to/wave3/release
```

The project resolver checks file extensions before querying metadata for .NET project and solution markers. The desktop shares one sampled process list between listener attribution and actions and uses the coordinator's system memory history. A separate trial with deferred system-font enumeration changed median USS and RSS by less than 2 MiB and increased median startup time relative to the Wave 3 build. That change was reverted.

| Workload | Ports seen | Python v3.0.4 scan p50 / p95 (ms) | Wave 3 Rust scan p50 / p95 (ms) | Follow-up Rust scan p50 / p95 (ms) |
|---|---:|---:|---:|---:|
| Ambient only | 47 | 645.2 / 718.6 | 809.0 / 2161.0 | 526.0 / 553.4 |
| 8 listeners | 55 | 651.4 / 673.0 | 813.0 / 872.0 | 530.0 / 540.8 |
| 50 steady listeners | 97 | 683.3 / 699.4 | 814.0 / 846.6 | 532.0 / 545.8 |
| 50 listeners, 10 silent | 97 | 704.4 / 729.9 | 833.0 / 845.8 | 551.0 / 557.6 |
| 50 listeners with churn | 97–101 | 758.3 / 776.9 | 820.0 / 850.2 | 542.0 / 568.0 |

The churn workers completed 29,148 cycles across all three versions. The follow-up's internal median and p95 were lower than both preceding builds in all five workloads. With 50 listeners and churn, the median fell by 34% from Wave 3 and 29% from Python. The median wall time including startup was 556.1 ms in the same workload, compared with 834.3 ms for Wave 3 and 963.5 ms for Python.

| Desktop metric | Python v3.0.4 p50 / p95 | Wave 3 Rust p50 / p95 | Follow-up Rust p50 / p95 |
|---|---:|---:|---:|
| Time to visible window (ms) | 704.0 / 930.9 | 359.8 / 555.9 | 482.1 / 832.5 |
| USS (MiB) | 43.57 / 44.29 | 61.73 / 61.77 | 57.30 / 57.44 |
| Private Bytes (MiB) | 46.92 / 47.78 | 94.58 / 94.81 | 89.98 / 91.03 |
| RSS (MiB) | 67.96 / 68.70 | 97.37 / 97.40 | 92.93 / 93.10 |
| CPU during visible auto-refresh (% of one logical core) | 6.5 / 6.5 | 4.5 / 4.9 | 4.0 / 5.0 |

The follow-up lowered all three median memory counters by about 4–5 MiB from Wave 3. Python still uses less desktop memory. The follow-up showed a visible window sooner than Python and later than the previous Rust build in this three-launch sample. The live-host scan comparison supports the latency improvement. Desktop memory, warm isolated scans, and timing through the first rendered scan remain open for full M4 performance sign-off.

The follow-up Criterion run estimated 1.53 ms for cold project resolution across eight fixture repositories. One desktop working-set sample attributed 12.05 MiB of resident image pages to the NVIDIA OpenGL driver modules loaded by Rust. The paired desktop table measures the whole process. [Win32 working-set API](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-queryworkingset)
