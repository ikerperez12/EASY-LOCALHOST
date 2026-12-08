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

The Rust desktop reached a visible window about 42% sooner at p50 and used more memory on all three counters. The CPU sample reflects different default scan schedules. At the end of Wave 3, scan latency and desktop memory both remained open for M4. This run measures full-host fresh scans and first window visibility.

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

The follow-up lowered all three median memory counters by about 4–5 MiB from Wave 3. Python still used less desktop memory. The follow-up showed a visible window sooner than Python and later than the previous Rust build in this three-launch sample. The live-host scan comparison supports the latency improvement.

The follow-up Criterion run estimated 1.53 ms for cold project resolution across eight fixture repositories. One desktop working-set sample attributed 12.05 MiB of resident image pages to the NVIDIA OpenGL driver modules loaded by Rust. The paired desktop table measures the whole process. [Win32 working-set API](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-queryworkingset)

## Listener-scoped process inspection and first render

The final scan build batches Win32 process inspection by the PIDs in the listener table. The desktop reuses its existing process snapshot. The final desktop build uses the same visible Auto interval as v3.0.4 at 7 seconds. This run used 51 ambient listeners and nine fresh scans per version and workload.

```powershell
cargo build --release --locked
cargo build -p easy-cli --example isolated_scan --release --locked
cargo build -p easy-app --release --locked --features benchmark-render --target-dir target/benchmark-render
python scripts/benchmark-wave3.py --scan-trials 9 --gui-trials 3 --isolated-trials 25 --render-trials 3
```

| Workload | Ports seen | Python v3.0.4 p50 / p95 (ms) | Rust v4.0.0 p50 / p95 (ms) |
|---|---:|---:|---:|
| Ambient only | 51 | 652.9 / 677.9 | 512.0 / 541.8 |
| 8 listeners | 59 | 657.9 / 734.7 | 512.0 / 518.0 |
| 50 steady listeners | 101 | 685.8 / 700.6 | 514.0 / 544.0 |
| 50 listeners, 10 silent | 101 | 702.3 / 718.3 | 531.0 / 537.2 |
| 50 listeners with churn | 101–105 | 752.5 / 762.2 | 534.0 / 550.6 |

The churn workers completed 18,645 cycles. The median internal scan was 29% lower with 50 listeners and churn. Median process wall time including startup was 548.8 ms in Rust and 928.6 ms in Python.

The isolated comparison reuses each pipeline for 25 timed scans after one priming scan. Both versions read the OS socket table with active fixtures and keep only rows owned by the fixture process. The empty case supplies no rows to either pipeline. Churn workers completed 37,481 cycles, with 50–54 fixture ports seen across both versions.

| Warm workload | Python v3.0.4 p50 / p95 (ms) | Rust v4.0.0 p50 / p95 (ms) |
|---|---:|---:|
| Empty input | <0.01 / <0.01 | <0.01 / <0.01 |
| 8 listeners | 72.3 / 83.7 | 18.3 / 22.9 |
| 50 steady listeners | 100.5 / 110.0 | 32.8 / 34.0 |
| 50 listeners, 10 silent | 554.2 / 565.4 | 478.3 / 483.7 |
| 50 listeners with churn | 608.5 / 632.6 | 487.2 / 502.4 |

The first-render samples include eight fixture listeners plus the host's ambient load. The Python timestamp comes from Tk's idle callback after rendering the last localhost group batch. The Rust timestamp comes from the OpenGL paint callback for the first frame with nonempty scan results. Both record application rendering milestones. Windows compositor presentation is outside this timing. The Rust marker is enabled only in the benchmark build.

| Desktop metric | Python v3.0.4 p50 / p95 | Rust v4.0.0 p50 / p95 |
|---|---:|---:|
| Time to visible window (ms) | 857.7 / 966.4 | 442.4 / 625.3 |
| Time to first rendered scan (ms) | 3414.4 / 3613.4 | 647.0 / 930.6 |
| USS at four seconds (MiB) | 43.24 / 43.75 | 60.38 / 61.39 |
| Private Bytes at four seconds (MiB) | 47.12 / 47.45 | 94.66 / 95.22 |
| RSS at four seconds (MiB) | 67.27 / 68.06 | 96.03 / 97.02 |
| CPU during a seven-second Auto window (% of one logical core) | 6.9 / 10.1 | 8.9 / 24.8 |

The desktop figures use three launches per version. The median first rendered scan was 81% faster in Rust. This run verifies the scan and startup improvements and still shows higher desktop memory on all three counters.

A separate three-launch run sampled memory eight seconds after the window appeared and averaged CPU over the subsequent 21 seconds. The longer window includes roughly three Auto refresh intervals. The short and long samples show different CPU results. Both show higher Rust desktop memory.

```powershell
python scripts/benchmark-wave3.py --scan-trials 0 --gui-trials 3 --gui-settle-seconds 8 --gui-cpu-seconds 21
```

| Desktop metric | Python v3.0.4 p50 / p95 | Rust v4.0.0 p50 / p95 |
|---|---:|---:|
| USS at eight seconds (MiB) | 42.12 / 47.08 | 60.16 / 60.90 |
| Private Bytes at eight seconds (MiB) | 46.59 / 50.50 | 93.62 / 94.12 |
| RSS at eight seconds (MiB) | 66.59 / 71.47 | 95.83 / 96.58 |
| CPU during a 21-second Auto window (% of one logical core) | 3.9 / 5.5 | 1.0 / 1.0 |

Desktop memory remains above the v3.0.4 comparison on USS, Private Bytes, and RSS. The longer CPU run favors Rust. The acceptance criteria also require the remaining behavioral and visual checks in the [parity checklist](parity-checklist-v3.0.4.md).

## Desktop security controls and diagnostic buffer

This paired run compares Python v3.0.4, Rust `b4c06d9`, and Rust `3fa7b59` on the same Windows host. The last build adds the [desktop security controls](SECURITY.md#23-controles-de-seguridad-del-escritorio) and lowers the capacity of the rolling diagnostic channel from 128,000 to 4,096 lines. The structured audit log is separate. All three builds used their default settings, including active localhost checks. The host had 51 ambient listeners. Each scan workload used seven fresh processes per version in rotating order.

```powershell
cargo build --release --locked
cargo build -p easy-app --release --locked --features benchmark-render --target-dir target/benchmark-render
python scripts/benchmark-wave3.py --scan-trials 7 --gui-trials 3 --gui-settle-seconds 8 --gui-cpu-seconds 14 --render-trials 3 --compare-rust-dir path/to/b4c06d9/release
```

| Workload | Ports seen | Python v3.0.4 p50 / p95 (ms) | Rust `b4c06d9` p50 / p95 (ms) | Rust `3fa7b59` p50 / p95 (ms) |
|---|---:|---:|---:|---:|
| Ambient only | 51 | 678.9 / 696.0 | 521.0 / 525.0 | 519.0 / 524.1 |
| 8 listeners | 59 | 691.8 / 706.2 | 520.0 / 541.8 | 524.0 / 530.0 |
| 50 steady listeners | 101 | 733.8 / 894.5 | 525.0 / 532.5 | 525.0 / 528.4 |
| 50 listeners, 10 silent | 101 | 759.6 / 770.5 | 550.0 / 615.7 | 550.0 / 588.7 |
| 50 listeners with churn | 101–105 | 819.5 / 841.1 | 560.0 / 577.4 | 559.0 / 567.2 |

The churn workers completed 21,456 cycles across the three builds. For 50 listeners with churn, the current Rust build cut median scan time by 32% and p95 by 33% against Python. Median process wall time including startup was 1,052.8 ms in Python, 579.2 ms in the previous Rust build, and 576.5 ms in the current one. The two Rust builds had similar internal scan medians across the five workloads.

The desktop sample used three fresh launches per version, with memory sampled eight seconds after the window appeared and CPU averaged over the following 14 seconds. The rendered-scan run used the separate OpenGL marker build and the same Tk idle callback as before. It compared Python and the current Rust build with eight fixture listeners plus ambient load.

| Desktop metric | Python v3.0.4 p50 / p95 | Rust `b4c06d9` p50 / p95 | Rust `3fa7b59` p50 / p95 |
|---|---:|---:|---:|
| Time to visible window (ms) | 691.0 / 1081.8 | 430.2 / 649.1 | 400.6 / 622.9 |
| Time to first rendered scan (ms) | 3725.9 / 3906.7 | — | 648.2 / 913.6 |
| USS (MiB) | 41.68 / 43.29 | 61.69 / 61.78 | 55.84 / 56.65 |
| Private Bytes (MiB) | 45.66 / 47.34 | 95.31 / 96.04 | 89.03 / 91.30 |
| RSS (MiB) | 64.14 / 65.76 | 97.38 / 98.66 | 91.47 / 92.29 |
| CPU during a 14-second Auto window (% of one logical core) | 4.0 / 6.5 | 0.8 / 0.9 | 0.9 / 1.0 |

Median USS, Private Bytes, and RSS fell by 5.84, 6.28, and 5.90 MiB respectively compared with the previous Rust build. The current build rendered the first scan 83% sooner than Python and used less CPU in the 14-second window. Its median RSS still exceeded Python by 27.33 MiB. The memory difference and the remaining [parity checks](parity-checklist-v3.0.4.md) keep M4 open.

## Installed desktop preview

On 2026-12-08, the same Windows machine ran Python v3.0.4, the Rust package at `2f0ea0b`, and the desktop preview at `65718a4` in rotating order. The preview reuses the 128 px PNG frame from the existing ICO for the window, tray, and header. It also keeps the existing port view models when the incoming port records match. The binary installed for this run had SHA-256 `e6c3827612d6a7fc2f95a60137c5eda6ad309da21fc56ede00f9fc44d4fc5cdf`.

```powershell
cargo build --release --locked
cargo build -p easy-app --release --locked --features benchmark-render --target-dir target/benchmark-render
python scripts/benchmark-wave3.py --scan-trials 5 --gui-trials 3 --gui-settle-seconds 8 --gui-cpu-seconds 14 --render-trials 3 --compare-rust-dir path/to/2f0ea0b/release
```

| Metric | Python v3.0.4 p50 / p95 | Rust `2f0ea0b` p50 / p95 | Rust preview p50 / p95 |
|---|---:|---:|---:|
| Scan with 50 listeners and churn (ms) | 702.7 / 823.5 | 514.0 / 528.2 | 519.0 / 522.6 |
| Same scan with process startup (ms) | 901.6 / 1028.7 | 527.7 / 542.9 | 533.0 / 538.5 |
| Window visible (ms) | 512.7 / 875.3 | 304.5 / 533.0 | 285.7 / 498.1 |
| First rendered scan (ms) | 2717.2 / 2729.0 | — | 569.4 / 779.7 |
| USS (MiB) | 40.73 / 44.49 | 51.10 / 53.40 | 41.93 / 43.27 |
| Private Bytes (MiB) | 45.10 / 49.13 | 85.04 / 87.25 | 73.68 / 75.37 |
| RSS (MiB) | 63.20 / 66.95 | 89.08 / 90.78 | 77.32 / 82.65 |
| CPU during Auto refresh (% of one logical core) | 3.1 / 4.5 | 0.4 / 0.4 | 0.4 / 0.4 |

The churn workload used five fresh processes per build and completed 13,430 fixture cycles. The desktop runs used three starts per build. The preview cut median desktop RSS by 11.76 MiB from the previous Rust package. Its median USS is 1.20 MiB higher than Python and its RSS is 14.12 MiB higher. The preview rendered the first scan 79% sooner than Python. Timing still uses the rendering callbacks described above.

For the sustained Windows validation, [the soak runner](../scripts/soak-localhost.py) starts the installed preview in an isolated profile, adds 50 loopback fixtures, and records memory, handles, and window response once per minute. Its final JSON includes the exact executable hash and the median change from the first five post-warmup samples to the last five. The short smoke on the earlier preview exercised the monitor before starting the four-hour run.

```powershell
$env:PYTHONDONTWRITEBYTECODE = '1'
python scripts/soak-localhost.py --exe dist/local-preview-ready/EasyLocalhost.exe --output dist/qa/soak-4h.csv
```

## Installed preview with shared-process protection and native hooks

The 2026-12-08 paired run used the installed Rust build at `c17dbb2`, the earlier Rust build at `2f0ea0b`, and Python v3.0.4. The installed desktop SHA-256 was `bbfae21629e0fe4544501827aa4d7048af325bb7b5c58a00ac495ee8220c52f3`. The workspace release binary used for the desktop measurements had the same hash. Time to first render used the instrumented build from the same source, as described above.

The host had 47 to 48 ambient listeners. Each scan workload used five fresh processes per build in rotating order. The 50-listener churn workload completed 15,261 fixture cycles and detected 97 to 102 total listeners across the variants. Desktop figures use three launches per build, the memory sample at eight seconds, and a 14-second CPU window.

| Metric | Python v3.0.4 p50 / p95 | Rust `2f0ea0b` p50 / p95 | Installed Rust p50 / p95 |
|---|---:|---:|---:|
| Scan with 50 listeners and churn (ms) | 759.2 / 793.6 | 527.0 / 544.6 | 542.0 / 570.2 |
| Same scan with process startup (ms) | 1,016.7 / 1,054.0 | 546.5 / 576.6 | 608.3 / 638.7 |
| Window visible (ms) | 655.1 / 1,162.1 | 326.5 / 1,525.9 | 341.7 / 992.4 |
| First rendered scan (ms) | 3,116.8 / 3,254.8 | — | 612.5 / 861.3 |
| USS (MiB) | 40.81 / 41.17 | 54.44 / 55.19 | 43.13 / 45.50 |
| Private Bytes (MiB) | 44.82 / 45.20 | 86.46 / 88.30 | 75.95 / 77.61 |
| RSS (MiB) | 63.72 / 63.91 | 89.52 / 90.82 | 78.75 / 81.15 |
| CPU during Auto refresh (% of one logical core) | 4.2 / 9.0 | 1.3 / 1.5 | 0.4 / 0.6 |

Compared with Python, the installed Rust preview reduced median scan time by 28.6% and time to first rendered scan by 80.3%. Median RSS was 10.77 MiB lower than on the preceding Rust build and 15.03 MiB higher than on Python. Median USS and Private Bytes were 2.31 MiB and 31.13 MiB higher than on Python. All three memory counters still exceed the Python baseline, and M4 parity remains open.

### Four-hour Windows run

The `bbfae21629e0` executable ran with 50 loopback fixtures for 14,402.644 seconds and returned exit code 0. The runner captured 241 samples with a maximum gap of 60.048 seconds. The test window remained unpinned in an isolated profile. Its highest message-loop response time after warmup was 0.367 ms.

| Metric | First five samples after warmup, median | Last five samples, median | Peak after warmup |
|---|---:|---:|---:|
| Handles | 388 | 389 | 404 |
| Threads | 12 | 12 | 14 |
| RSS (MiB) | 40.43 | 34.64 | 71.76 |
| USS (MiB) | 22.20 | 15.48 | 34.43 |
| Private Bytes (MiB) | 84.74 | 90.82 | 91.76 |

Private Bytes increased by 6.07 MiB between the initial and final samples. Across successive 30-minute windows after warmup, its median ranged from 88.40 to 91.36 MiB. The last window had a median of 91.19 MiB. The run exercises the visible window and continuous scan for four hours. Longer runs are needed to distinguish the observed memory drift from a long-term leak.

The released Python 3.0.4 portable executable is 19.46 MiB (20,406,153 bytes). Its local copy matched the GitHub release asset SHA-256. The Rust `bbfae21629e0` portable executable is 9.28 MiB (9,728,512 bytes), a 52.3% reduction. [Python v3.0.4 release](https://github.com/ikerperez12/EASY-LOCALHOST/releases/tag/v3.0.4)

### Installed compact preview

The final paired run on 2026-12-08 used desktop build `e50d747` with SHA-256 `9aead91e0c07583df7a8d7ab01ca5a1d8863db5c23aa47a5bda697654190b6ac`. It repeated the same five scan trials and three desktop launches per version. The host had 51 ambient listeners. The churn workload completed 13,968 fixture cycles and detected 101 to 105 total ports across the variants.

| Metric | Python v3.0.4 p50 / p95 | Rust `2f0ea0b` p50 / p95 | Installed compact preview p50 / p95 |
|---|---:|---:|---:|
| Scan with 50 listeners and churn (ms) | 803.5 / 805.5 | 512.0 / 518.8 | 515.0 / 531.2 |
| Same scan with process startup (ms) | 1,004.2 / 1,008.1 | 529.6 / 537.5 | 540.1 / 547.4 |
| Window visible (ms) | 600.5 / 614.2 | 359.3 / 360.4 | 344.2 / 520.2 |
| First rendered scan (ms) | 3,205.8 / 3,232.3 | — | 619.3 / 826.7 |
| USS (MiB) | 39.62 / 44.23 | 56.79 / 56.87 | 41.13 / 42.50 |
| Private Bytes (MiB) | 43.16 / 48.03 | 89.65 / 90.16 | 73.04 / 73.25 |
| RSS (MiB) | 62.20 / 66.79 | 92.48 / 92.55 | 76.87 / 78.27 |
| CPU during Auto refresh (% of one logical core) | 5.5 / 6.3 | 0.9 / 1.0 | 0.9 / 1.1 |

Compared with Python, the compact preview reached its first rendered scan 80.7% sooner, reduced median scan time by 35.9%, and used 83.6% less CPU in the measured Auto window. Median RSS fell 15.61 MiB from the earlier Rust build and exceeded the Python measurement by 14.67 MiB. The compact executable is 9.28 MiB (9,729,024 bytes).

The first four-hour repetition for this executable began at 20:46 CET and ended early. It recorded 196 samples through 11,710.396 seconds, one 7,982 ms message-loop response, and an unexpected application exit with code 0. The cause of the exit remains undetermined. The successful four-hour run reported above used the previous desktop executable.

A fresh run of the same installed executable started at 00:17 CET on 2026-12-09. The runner now preserves the isolated application logs on failure. A short fixture run verified that ending its own test process produces those logs and a nonzero runner status.

An independent native check paused an isolated instance of the compact executable for 10 seconds and resumed it. The same process identity responded to the message-loop probe in 0.169 ms after resumption. This check covers an application pause. Full Windows suspend and reconnect validation remains open.
