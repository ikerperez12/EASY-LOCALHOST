# Easy Localhost v3.0.4 — Empirical Python Baseline Benchmarks

> **Pinned Reference**:
> - **Release Tag**: `v3.0.4` (`4fdde5a83b5f8f3a5e7e541994db7ba28d57631e`)
> - **Pinned `main` / Branch Base Commit**: `2fbc036ddcde44374681cfad745f3dae5bb676f6` (source `src/` and `tests/` are byte-identical to `v3.0.4`)
> - **Status**: Empirical measurements executed against unmodified `src/*.py` with `$env:PYTHONDONTWRITEBYTECODE=1`. Zero fabricated estimates.

---

## 1. Test Environment & Methodology

### 1.1 Hardware & Runtime Environment

| Component | Measured Specification |
|---|---|
| **OS** | Microsoft Windows 11 Home (`10.0.26200`, 64-bit) |
| **CPU** | AMD Ryzen 7 7735HS with Radeon Graphics (`8` cores / `16` logical processors, `3201 MHz` base) |
| **System RAM** | `15.24 GB` physical RAM |
| **Desktop Display** | Live Windows Desktop session (`2560 x 1440` verified via `tkinter.Tk()`) |
| **Python Runtime** | Python `3.14.0` (`64-bit AMD64`, `[MSC v.1944]`, `PYTHONDONTWRITEBYTECODE=1`) |
| **Key Dependencies** | `psutil 7.2.1`, `customtkinter 5.2.2`, `pillow 12.3.0`, `pyinstaller 6.19.0` |

### 1.2 Measurement Rules & Metric Definitions

Per **Binding Errata #10** (honest Windows memory metrics), all memory figures distinguish three independent Win32/psutil counters rather than conflating Working Set with Private Commit:
- **USS (Unique Set Size / Private Working Set)**: `psutil.Process.memory_full_info().uss` — physical RAM pages exclusively owned by the process (not shared with DLLs/other processes).
- **Private Bytes (Commit / `PrivateUsage`)**: `psutil.Process.memory_info().private` — committed private virtual memory (`pagefile`).
- **RSS (Working Set / `wset`)**: `psutil.Process.memory_info().rss` — total resident physical memory including shared DLLs (`python314.dll`, `tk86t.dll`, `tcl86t.dll`, etc.).

**CPU Measurement**: Measured via process kernel + user CPU time delta (`cpu_times().user + cpu_times().system`) over the exact wall-clock window:
- **CPU % (1 Core = 100%)**: `(delta_cpu_s / delta_wall_s) * 100` (can exceed `100%` when `ThreadPoolExecutor` workers execute in parallel across cores).
- **CPU % (System Total)**: `(CPU % 1 Core) / 16` across all 16 logical processors.
- **Projected `Auto (7s)` Duty Cycle**: `(cpu_ms_per_refresh / 7000 ms) * 100` representing steady-state background CPU cost under default `RefreshMode.AUTO` (`7000 ms`).

**Dual-Scope Isolation**: The live Windows 11 test host carried `63–66` ambient OS/desktop listening sockets (`svchost.exe`, `System`, `com.docker.backend.exe`, `Antigravity.exe`, `language_server.exe`, etc.). To avoid hiding ambient noise OR conflating OS listeners with controlled workloads, Workloads 1–3 report **both**:
1. **Isolated Target Scope** (filtering `psutil.net_connections` inside the external scratch harness to `[]` or the spawned test server PID only; `src/*.py` untouched), and
2. **Full Live Host Scope** (unmodified `LocalhostController.refresh()` across spawned test servers + ambient host ports).

**Process Cleanup**: All temporary loopback server processes ran in isolated child worker processes and were cleanly terminated in `finally` blocks (`STOP` -> `wait` -> `terminate`/`kill`); post-run `Win32_Process` inspection confirmed zero remaining temporary Python server processes.

---

## 2. Cold Import & Desktop GUI Startup (`PYTHONDONTWRITEBYTECODE=1`)

Measured across fresh isolated Python subprocesses (5 trials for imports; 3 trials for live GUI window creation + first scan completion on `2560 x 1440` display):

| Startup Stage | Samples | Min (ms) | p50 (ms) | Mean (ms) | p95 (ms) | Max (ms) | Post-Stage Memory (USS / Private / RSS) |
|---|---:|---:|---:|---:|---:|---:|---|
| **Backend Cold Import + `LocalhostController()`** (in-process) | 5 | 88.47 | **90.53** | 99.52 | **116.62** | 117.74 | `17.00–17.12` / `19.56–19.64` / `29.62–29.73` MB |
| **Backend Cold Startup** (full subprocess spawn -> exit) | 5 | 263.11 | **271.17** | 280.73 | **310.65** | 315.78 | *(same process as above)* |
| **GUI Module Cold Import** (`import app`, in-process) | 5 | 270.25 | **276.90** | 326.84 | **454.76** | 486.60 | `24.32–24.52` / `27.21–27.52` / `42.45–42.68` MB |
| **GUI Module Cold Import** (full subprocess spawn -> exit) | 5 | 455.94 | **458.93** | 516.15 | **657.49** | 692.73 | *(same process as above)* |
| **Live GUI Window Init** (`EasyLocalhostApp()` constructed) | 3 | 446.87 | **457.22** | 521.01 | **638.77** | 658.94 | *(measured before first scan)* |
| **Live GUI First Scan Rendered** (`total_scans >= 1` & UI flushed) | 3 | 3224.09 | **3374.83** | 3393.96 | **3562.15** | 3582.96 | **`42.54–43.05` / `46.95–47.22` / `79.06–79.64` MB** |

> **GUI Cold Startup Notes**:
> - During the 3 live GUI window trials, `EasyLocalhostApp` scanned `63–64` ambient host ports grouped into `19–20` collapsed folders (`timed_out=False` across all 3 runs; total subprocess lifetime `3797.33–4121.44 ms` including clean `_on_close()` teardown).
> - **Scope note on `EasyLocalhost.exe` (PyInstaller onefile)**: `dist/EasyLocalhost.exe` was not built inside this docs-only worktree, so single-file PyInstaller archive decompression overhead to `_MEIPASS` is not included above and remains an additional real-world cold-start cost in `v3.0.4` binary releases.

---

## 3. Workload 1 — Idle (`0` Spawned Test Servers)

### 3.1 Workload 1A: Isolated `0`-Port Controller Idle (`30` refresh cycles + `2.0s` idle wait)

| Metric | Observed Measurement |
|---|---|
| Active Ports Monitored | `0` (`psutil.net_connections` patched to `[]` inside harness) |
| Cold-Cache `refresh()` | `0.012 ms` |
| Warm `refresh()` Latency (`n=30`) | `min = 0.000 ms`, **`p50 = 0.001 ms`**, `mean = 0.001 ms`, **`p95 = 0.001 ms`**, `max = 0.003 ms` |
| Memory at Init (USS / Private / RSS) | `17.05 MB` / `19.50 MB` / `29.61 MB` |
| Memory After 30 Cycles (USS / Private / RSS) | **`17.05 MB`** / **`19.56 MB`** / **`29.67 MB`** (Peak WSS `29.67 MB`) |
| CPU % (`2.0s` idle wait between timer ticks) | **`0.00%`** (1 core & system) |
| CPU % (continuous scan loop / `Auto 7s` duty) | `0.00 ms CPU / refresh` (`0.00%`) |

### 3.2 Workload 1B: Live Host Ambient Idle (`0` test servers spawned; `63–66` ambient OS/IDE listeners)

| Metric | Observed Measurement |
|---|---|
| Active Ports Monitored | `63–66` ambient host listeners (cumulative across 20 cycles: `809` active, `441` listening, `21` zombie) |
| Cold-Cache `refresh()` | `693.028 ms` (`63` ports) |
| Warm `refresh()` Latency (`n=20`) | `min = 595.237 ms`, **`p50 = 619.779 ms`**, `mean = 640.355 ms`, **`p95 = 713.456 ms`**, `max = 924.248 ms` |
| Memory at Init -> After 20 Cycles | `17.12 -> 21.63 MB` USS \| `19.55 -> 25.53 MB` Private \| `29.71 -> 34.77 MB` RSS (Peak WSS `36.57 MB`) |
| CPU per Refresh & Continuous Loop | `226.562 ms CPU / refresh` (`4.5312 s` CPU over `12.809 s` wall) -> `35.38%` (1 core) / `2.211%` (system) |
| Projected `Auto (7s)` CPU Duty Cycle | **`3.237%` (1 core)** / **`0.2023%` (system)**; `0.00%` during `2.0s` idle sleep between ticks |

---

## 4. Workload 2 — Normal Load (`8` Local Ephemeral TCP/HTTP Servers)

Test fleet composition: single isolated child process (`PID 39440`, `cwd = EASY-LOCALHOST-wt-docs`) listening on `8` ephemeral `127.0.0.1` ports (`6` HTTP/1.1 `204 No Content` responders + `2` non-HTTP immediate-close TCP listeners).

| Metric | 2A: Isolated `8`-Server Scope (`n=30`) | 2B: Live Host Scope (`8` test + ambient = `71–72` ports, `n=20`) |
|---|---|---|
| **Cold-Cache `refresh()`** | `37.023 ms` (`8` ports) | `673.572 ms` (`71` ports) |
| **Warm `refresh()` p50** | **`33.200 ms`** | **`628.245 ms`** |
| **Warm `refresh()` p95** | **`44.093 ms`** | **`684.545 ms`** |
| **Warm Min / Mean / Max** | `27.902` / `34.752` / `47.656 ms` | `613.935` / `637.274` / `688.417 ms` |
| **Status Classification** | `180` active, `60` listening (`6` HTTP + `2` TCP each scan) | `921` active, `480` listening, `20` zombie cumulative |
| **Memory Before -> After (USS)** | `17.09 -> 20.40 MB` | `17.09 -> 23.24 MB` |
| **Memory Before -> After (Private)** | `19.53 -> 23.11 MB` | `19.57 -> 26.73 MB` |
| **Memory Before -> After (RSS)** | `29.65 -> 33.45 MB` (Peak `34.35 MB`) | `29.65 -> 36.32 MB` (Peak `38.23 MB`) |
| **CPU ms / Refresh** | `47.396 ms` (`1.4219 s` CPU in `1.0432 s` wall) | `216.406 ms` (`4.3281 s` CPU in `12.7475 s` wall) |
| **Continuous Loop CPU %** | `136.30%` (multi-thread) / `8.519%` (system) | `33.95%` (1 core) / `2.122%` (system) |
| **Projected `Auto (7s)` CPU %** | **`0.677%` (1 core)** / **`0.0423%` (system)** | **`3.092%` (1 core)** / **`0.1932%` (system)** |

---

## 5. Workload 3 — Stress (`50` Simultaneous Servers + Silent Timeouts + Rapid Churn)

Three stress sub-workloads were executed against isolated `50`-port server fleets on `127.0.0.1`:
- **3A (Steady `50` Fast Ports)**: `40` HTTP/1.1 `204` servers + `10` fast non-HTTP TCP listeners (`PID 28972`).
- **3B (Silent-Timeout Fan-Out `50` Ports)**: `40` HTTP/1.1 `204` servers + `10` silent-stall TCP listeners that accept TCP and withhold HTTP bytes, triggering `HEALTH_CHECK_TIMEOUT = 0.45s` (`PID 21816`).
- **3C (`50` Ports + Rapid Open/Close Churn)**: `40` HTTP `204` + `10` fast TCP + `4` concurrent churn worker threads performing **`8,709` ephemeral open/listen/close socket cycles** concurrently during scans (`PID 22568`).

| Metric | 3A Isolated `50` Steady (`n=25`) | 3A Live Host (`113–117` ports, `n=15`) | 3B Isolated `50` w/ 10 Timeouts (`n=8`) | 3C Isolated `50` + Churn (`n=25`) | 3C Live Host (`116–120` ports, `n=15`) |
|---|---|---|---|---|---|
| **Cold-Cache `refresh()`** | `110.972 ms` | `750.542 ms` | `629.295 ms` | `746.411 ms` (`53` ports) | `1065.653 ms` (`118` ports) |
| **Warm `refresh()` p50** | **`102.315 ms`** | **`819.994 ms`** | **`643.260 ms`** | **`738.566 ms`** | **`1131.153 ms`** |
| **Warm `refresh()` p95** | **`117.117 ms`** | **`1095.545 ms`** | **`671.216 ms`** | **`837.592 ms`** | **`2264.338 ms`** |
| **Warm Min / Mean / Max** | `82.794` / `101.949` / `124.927 ms` | `727.026` / `875.709` / `1207.510 ms` | `607.322` / `640.242` / `679.822 ms` | `649.487` / `747.554` / `863.518 ms` | `800.854` / `1336.288` / `2398.101 ms` |
| **Cumulative Port States** | `1000` active, `250` listening | `1209` active, `498` listening, `15` zombie | `320` active, `80` listening | `1000` active, `250` listening, **`97` zombie** | `1204` active, `516` listening, **`69` zombie** |
| **Memory Before -> After (USS)** | `17.07 -> 23.35 MB` | `16.96 -> 25.12 MB` | `17.17 -> 25.16 MB` | `17.09 -> 26.50 MB` | `16.95 -> 29.90 MB` |
| **Memory Before -> After (Private)** | `19.48 -> 26.96 MB` | `19.37 -> 28.43 MB` | `19.63 -> 29.36 MB` | `19.55 -> 29.64 MB` | `19.47 -> 33.36 MB` |
| **Memory Before -> After (RSS)** | `29.65 -> 36.47 MB` (Peak `39.23`) | `29.57 -> 38.20 MB` (Peak `41.40`) | `29.78 -> 38.26 MB` (Peak `41.44`) | `29.66 -> 39.59 MB` (Peak `42.47`) | `29.56 -> 43.01 MB` (Peak `48.61`) |
| **CPU ms / Refresh** | `165.000 ms` | `479.167 ms` | `261.719 ms` | `284.375 ms` | `826.042 ms` |
| **Continuous Loop CPU %** | `161.65%` / `10.103%` sys | `54.69%` / `3.418%` sys | `40.87%` / `2.554%` sys | `38.03%` / `2.377%` sys | `61.80%` / `3.863%` sys |
| **Projected `Auto (7s)` CPU %** | **`2.357%` / `0.147%` sys** | **`6.845%` / `0.428%` sys** | **`3.739%` / `0.234%` sys** | **`4.062%` / `0.254%` sys** | **`11.801%` / `0.738%` sys** |

---

## 6. Key Empirical Findings Driving the `v4.x` Rust Migration

1. **Cold Startup & Baseline Footprint Bottleneck**:
   - Even before rendering the UI, importing Python + `customtkinter` + `PIL` consumes **`276.90 ms` (`458.93 ms` wall)** and **`24.4 MB` USS / `42.5 MB` RSS**.
   - Live desktop GUI time-to-first-scan-rendered is **`3.37 s` (`3374.83 ms` p50)** with **`42.5–43.1 MB` USS / `47.0–47.2 MB` Private / `79.1–79.6 MB` RSS**.
   - Migrating to native Rust (`v4.0.0`) removes interpreter boot, `tkinter`/`customtkinter` widget allocation, and PyInstaller archive extraction.

2. **Scan CPU & Allocation Scaling**:
   - In isolated `50`-port steady scans, `LocalhostController.refresh()` spends **`165.0 ms` CPU per cycle**; under live host churn (`116–120` total ports), CPU cost rises to **`826.0 ms` CPU per cycle** (`11.80%` of 1 core projected at `7s` auto-refresh) and **`p95 = 2264.3 ms`**.
   - Using native Win32 IP Helper (`GetExtendedTcpTable` / `GetExtendedUdpTable`) and Win32 process handles + async Tokio probes eliminates `psutil` object churn and GIL/thread-pool overhead.

3. **Synchronous Timeout & TCP Probe Architecture Limits**:
   - Workload `3B` proves that just `10` silent-stall TCP listeners push a `50`-port scan from `102.3 ms` p50 to **`643.3 ms` p50** (`0.45s` HTTP timeout + socket overhead).
   - On live Windows hosts with ambient system listeners that accept TCP without HTTP replies (Workload `1B`/`2B`), `v3.0.4` sits at `~620–628 ms` p50 every scan cycle and collapses TCP failure vs HTTP failure into coarse buckets without `HEAD -> GET` fallback (addressed by **Errata #9**).

4. **Churn Resilience Confirmed**:
   - Under `8,709` concurrent open/close churn cycles (Workload `3C`), `scanner.py` and `health_checker.py` processed `97` transient mid-scan socket closures (`PortStatus.ZOMBIE`) without unhandled exceptions, validating the need for strict `ProcessIdentity { pid, creation_time }` revalidation in `v4.x` (**Errata #1, #5, #6**).
