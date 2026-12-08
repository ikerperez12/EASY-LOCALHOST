# Easy Localhost v3.0.4 — Functional & Visual Parity Checklist

> **Baseline Reference**:
> - **Release Tag**: `v3.0.4` (`4fdde5a83b5f8f3a5e7e541994db7ba28d57631e`)
> - **Pinned `main` / Branch Base Commit**: `2fbc036ddcde44374681cfad745f3dae5bb676f6`
> - **Python Test Suite Verified**: `12 / 12` unit tests passing (`python -m unittest discover -s tests -v`)
> - **Source Modules Audited**: `src/main.py`, `src/models.py`, `src/controller.py`, `src/scanner.py`, `src/project_mapper.py`, `src/health_checker.py`, `src/actions.py`, `src/presentation_state.py`, `src/utils.py`, `src/app.py`, `tests/*.py`

This checklist defines the authoritative functional, visual, behavioral, and packaging inventory of **Easy Localhost v3.0.4**. Per **Milestone M3–M4 Parity Rules** (including **Binding Errata #13 & #14**), `insta` snapshot tests alone are insufficient: every `PAR-*` item below MUST be validated by **behavioral E2E tests** and/or **UI verification** against this baseline before `v4.0.0` achieves parity sign-off.

---

**Verified** records a behavior exercised by a runtime, integration, or presentation test. **Partial** records narrower evidence or a v4 behavior with differences from the legacy specification. **Open** records a remaining verification or compatibility gap. The checklist remains open for M4 sign-off.

## 1. Application Metadata & Packaging (`src/utils.py`, `file_version_info.txt`, `EasyLocalhost.spec`)

| ID | Behavior / Constant | Exact `v3.0.4` Specification | Source Reference | Verification Method | Parity Status |
|---|---|---|---|---|---|
| `PAR-META-01` | App display name & internal name | `APP_NAME = "Easy Localhost"`, `APP_DISPLAY_NAME = "Easy Localhost"`, `APP_AUTHOR = "Iker"`, `APP_EXE_NAME = "EasyLocalhost.exe"` | `src/utils.py:11-15` | Unit / Build | Verified |
| `PAR-META-02` | Window title format | `"{APP_DISPLAY_NAME} {APP_VERSION}"` -> `"Easy Localhost 3.0.4"` (updated to active `v4.x` version in migration) | `src/app.py:103`, `src/utils.py:13` | UI Behavioral | Verified |
| `PAR-META-03` | Portable executable & SHA256 artifact | Single-file Windows `.exe` (`console=False`, no console window), embedded icon `assets/icon.ico`, Windows `VSVersionInfo`, sidecar `.sha256` file | `EasyLocalhost.spec`, `file_version_info.txt`, `build.ps1` | Release CI | Verified |
| `PAR-META-04` | Local low-noise logging | `logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")` — no telemetry, no remote log shipping | `src/main.py:12-17` | Behavioral E2E | Partial |
| `PAR-META-05` | Asset path resolution | Resolves `assets/icon.ico` and `assets/icon.png` in both source dev tree and packaged binary | `src/utils.py:28-52` | Behavioral E2E | Verified |

---

## 2. Core Data Models & Refresh Modes (`src/models.py`, `tests/test_refresh_modes.py`)

| ID | Behavior / Model | Exact `v3.0.4` Specification | Source Reference | Verification Method | Parity Status |
|---|---|---|---|---|---|
| `PAR-MOD-01` | `PortStatus` states | 4 variants: `ACTIVE ("active")`, `LISTENING ("listening")`, `ZOMBIE ("zombie")`, `UNKNOWN ("unknown")` | `src/models.py:12-17` | Unit | Verified |
| `PAR-MOD-02` | `RefreshMode` variants & cycle order | Exact UI cycle order: `AUTO ("auto")` -> `FIXED_10S ("10s")` -> `FIXED_5S ("5s")` -> `MANUAL ("manual")` -> wraps to `AUTO` | `src/models.py:20-34,58-61`, `tests/test_refresh_modes.py:20-29` | Unit + UI E2E | Verified |
| `PAR-MOD-03` | Refresh intervals (ms) | `AUTO = 7000`, `FIXED_10S = 10000`, `FIXED_5S = 5000`, `MANUAL = None` (default `DEFAULT_SCAN_INTERVAL = 7000`) | `src/models.py:36-41,64-66`, `src/utils.py:18`, `tests/test_refresh_modes.py:31-35` | Unit + Behavioral E2E | Verified |
| `PAR-MOD-04` | Refresh button & status labels | Button: `"Refresh: Auto"`, `"Refresh: 10s"`, `"Refresh: 5s"`, `"Refresh: Manual"`; Footer status: `"Auto (7s)"`, `"10s"`, `"5s"`, `"Manual"` | `src/models.py:43-55,69-76`, `tests/test_refresh_modes.py:37-41` | Unit + UI Behavioral | Verified |
| `PAR-MOD-05` | `PortInfo` fields | `port: int`, `pid: int`, `process_name: str`, `exe_path: str`, `cwd: str`, `project_name: str`, `status: PortStatus`, `protocol: str = "TCP"`, `project_root: str = ""`, `command_line: Optional[str] = None`, `command_args: tuple[str, ...] = ()`, `http_status_code: Optional[int] = None` | `src/models.py:79-93` | Unit | Partial |
| `PAR-MOD-06` | `PortInfo.url` | `f"http://localhost:{port}"` | `src/models.py:95-98` | Unit | Verified |
| `PAR-MOD-07` | `PortInfo.display_name` | `project_name` if non-empty and `!= "Unknown"`, else `process_name` | `src/models.py:100-105` | Unit | Verified |
| `PAR-MOD-08` | `PortInfo.launch_path` | Precedence: `project_root or cwd or exe_path` | `src/models.py:107-110` | Unit | Verified |
| `PAR-MOD-09` | `PortInfo.command_file_path` | Scans `command_args[1:]`; skips empty or `-*` flags; strips `"`; checks raw path and `os.path.join(cwd, cleaned)` (if relative & `cwd` non-empty); returns first existing regular file (`isfile`) | `src/models.py:112-129`, `tests/test_refresh_modes.py:67-88` | Unit + Behavioral E2E | Verified |
| `PAR-MOD-10` | `PortInfo.source_display_path` | Precedence: `command_file_path or project_root or cwd or exe_path` | `src/models.py:131-134`, `tests/test_refresh_modes.py:88` | Unit | Verified |
| `PAR-MOD-11` | `PortInfo.command_preview` | `command_line` if present, else `" ".join(command_args)`, else `""` | `src/models.py:136-143` | Unit | Verified |
| `PAR-MOD-12` | `PortInfo` identity equality/hash | Equality & hash based strictly on `(port, pid)` | `src/models.py:145-151` | Unit | Open |
| `PAR-MOD-13` | `AppState` initial defaults | `ports=[]`, `last_scan_time=None`, `refresh_mode=RefreshMode.AUTO`, `is_scanning=False`, `always_on_top=True`, `total_scans=0` | `src/models.py:154-162` | Unit + UI Behavioral | Verified |

---

## 3. Port & Process Scanner (`src/scanner.py`, `tests/test_scanner.py`)

| ID | Scanner Rule | Exact `v3.0.4` Specification | Source Reference | Verification Method | Parity Status |
|---|---|---|---|---|---|
| `PAR-SCAN-01` | Read-only socket scan scope | Calls local OS TCP table (`inet`, `CONN_LISTEN` only); never modifies network config, files, or processes | `src/scanner.py:4-5,38,47` | Behavioral E2E | Verified |
| `PAR-SCAN-02` | Allowed local bind addresses | Strictly filters `laddr.ip` in `{"127.0.0.1", "::1", "0.0.0.0", "::"}`; ignores non-loopback interface-specific public binds | `src/scanner.py:18-25,53-55` | Unit + Behavioral E2E | Verified |
| `PAR-SCAN-03` | Socket deduplication & invalid PIDs | Deduplicates multiple sockets (e.g., IPv4 + IPv6) sharing the same `port` (keeps first encountered); skips entries with `pid is None` or `pid == 0` | `src/scanner.py:60-62` | Unit + Behavioral E2E | Partial |
| `PAR-SCAN-04` | Deterministic port ordering | `scan_localhost_ports()` returns ports sorted by `(port, pid)` ascending | `src/scanner.py:68` | Unit | Verified |
| `PAR-SCAN-05` | Process metadata extraction | Extracts `process_name` (default `"Unknown"`), `exe_path` (default `""`), `cwd` (default `""`), `command_args` tuple, `command_line` space-joined string; initial `status = LISTENING`, `protocol = "TCP"` | `src/scanner.py:71-103` | Behavioral E2E | Verified |
| `PAR-SCAN-06` | `AccessDenied` process handling | If opening `Process(pid)` raises `AccessDenied`, emits `PortInfo` with `process_name="[Access Denied]"`, `status=UNKNOWN`, empty paths/args instead of dropping the port | `src/scanner.py:107-120` | Behavioral E2E | Partial |
| `PAR-SCAN-07` | `NoSuchProcess` race handling | If process exits between socket enumeration and inspection, skips cleanly (`return None`) without crashing the scan | `src/scanner.py:104-106` | Behavioral E2E (Churn) | Verified |
| `PAR-SCAN-08` | CWD inference fallback | When `cwd` is unavailable: inspects `command_args[1:]` skipping `-*` flags, stripping `"`; returns first existing directory or `dirname(existing_file)`; falls back to `dirname(exe_path)` if existing directory, else `""` | `src/scanner.py:88-89,136-161`, `tests/test_scanner.py:12-26` | Unit + Behavioral E2E | Verified |
| `PAR-SCAN-09` | Global socket table `AccessDenied` handling | If connection enumeration raises `AccessDenied` or unexpected error, logs warning/error and returns `[]` cleanly | `src/scanner.py:39-44` | Unit | Partial |

---

## 4. Project Mapper (`src/project_mapper.py`, `tests/test_project_mapper.py`)

| ID | Mapping Rule | Exact `v3.0.4` Specification | Source Reference | Verification Method | Parity Status |
|---|---|---|---|---|---|
| `PAR-MAP-01` | Candidate resolution priority | Yields candidate dirs in order: (1) `command_args[1:]` normalized existing dirs/parents (excluding ignored runtime paths), (2) `cwd` (normalized existing dir, NOT filtered by ignored-segment check), (3) `exe_path` dir (excluding ignored runtime paths). First candidate whose `find_project_root()` contains a project marker wins | `src/project_mapper.py:41-69,110-132`, `tests/test_project_mapper.py:42-78` | Unit + Behavioral E2E | Verified |
| `PAR-MAP-02` | Fallback when no project marker found | Uses first non-marker candidate root -> normalized `cwd` -> normalized `exe_path`; if none exist, returns `("Unknown", "")` | `src/project_mapper.py:61-69` | Unit | Verified |
| `PAR-MAP-03` | Ignored runtime path segments | Case-insensitive path segment match (`/` and `\`): `{"node_modules", ".venv", "venv", "site-packages", "dist", "build", "__pycache__"}` skipped for `command_args` and `exe_path` candidates | `src/project_mapper.py:17-25,169-172`, `tests/test_project_mapper.py:42-59` | Unit | Verified |
| `PAR-MAP-04` | Upward root traversal limit & markers | `find_project_root` walks upward at most `max_depth = 12` levels looking for markers: `.git`, `package.json`, `pyproject.toml`, `setup.py`, `Cargo.toml`, `go.mod`, `pom.xml`, `build.gradle`, `docker-compose.yml`, `Dockerfile`, or any `*.sln` file | `src/project_mapper.py:27-38,72-90,175-188`, `tests/test_project_mapper.py:31-40` | Unit + Behavioral E2E | Partial |
| `PAR-MAP-05` | Project name resolution order | For resolved root: (1) `.git` remote `"origin"` URL repo name (or root basename if `.git` dir lacks origin URL), (2) `package.json` `"name"` (stripping `@scope/` by taking tail after `/`), (3) `os.path.basename(root)` or `"Unknown"` | `src/project_mapper.py:92-108,191-252`, `tests/test_project_mapper.py:17-29` | Unit | Verified |
| `PAR-MAP-06` | Git remote URL parsing | Strips trailing `/`, strips trailing `.git`, extracts segment after last `/` (HTTPS/SSH URL) or last `:` (`git@host:repo`), returns `None` if empty | `src/project_mapper.py:213-232`, `tests/test_project_mapper.py:24-28` | Unit | Verified |
| `PAR-MAP-07` | Bounded LRU cache & invalidation | `find_project_root` and `identify_project` use bounded cache (`maxsize=512`), exposed `clear_cache()` (v4.x MUST account for stale cache across folder renames/recreation or TTL) | `src/project_mapper.py:72,92,255-258` | Unit | Verified |

---

## 5. HTTP Health Checker & Controller (`src/health_checker.py`, `src/controller.py`)

| ID | Probing / Pipeline Rule | Exact `v3.0.4` Specification | Source Reference | Verification Method | Parity Status |
|---|---|---|---|---|---|
| `PAR-HLTH-01` | Loopback-only target constraint | Probing connects ONLY to `127.0.0.1` — never probes external hosts or LAN IPs | `src/health_checker.py:4,60,90` | Security + Behavioral E2E | Verified |
| `PAR-HLTH-02` | Concurrency & worker pool | Concurrent probing capped at `MAX_CONCURRENT_CHECKS = 24` workers (`thread_name_prefix="health"`), skipping empty list cleanly | `src/health_checker.py:18-21,31-37`, `src/utils.py:25` | Behavioral E2E | Verified |
| `PAR-HLTH-03` | TCP reachability pre-check | TCP connect check to `127.0.0.1:{port}` with `0.5s` timeout; failure -> `(PortStatus.ZOMBIE, None)` | `src/health_checker.py:54-55,85-93` | Behavioral E2E | Partial |
| `PAR-HLTH-04` | HTTP `HEAD /` probe & timeout | Sends `HEAD /` with `timeout = 0.45s` (`HEALTH_CHECK_TIMEOUT = 0.45`), headers `User-Agent: EasyLocalhost/{version} HealthCheck` and `Connection: close`; drains body (`response.read()`) and closes connection | `src/health_checker.py:57-82`, `src/utils.py:22` | Behavioral E2E | Partial |
| `PAR-HLTH-05` | HTTP response status mapping | Any valid HTTP response (including 3xx/4xx/5xx such as `404`/`405`/`500`) marks `PortStatus.ACTIVE` with `http_status_code = response.status` (Note: v4.x extends with Errata #9 `HEAD -> GET` fallback & 3-part result model while maintaining compatibility) | `src/health_checker.py:28-29,72-74` | Behavioral E2E | Verified |
| `PAR-HLTH-06` | Non-HTTP listener fallback | `HTTPException`, `OSError`, `socket.timeout` (or future error) after open TCP handshake marks `(PortStatus.LISTENING, None)` | `src/health_checker.py:45-47,75-76` | Behavioral E2E | Partial |
| `PAR-CTRL-01` | 3-stage `LocalhostController.refresh()` pipeline | (1) `scan_localhost_ports()`, (2) `identify_project_from_process` per port, (3) `check_ports_health(ports)`; returns `ScanResult(ports, elapsed_ms, scanned_at)` | `src/controller.py:21-50` | Behavioral E2E | Verified |

---

## 6. Presentation State, Grouping & Ordering (`src/presentation_state.py`, `src/app.py`)

| ID | Presentation Rule | Exact `v3.0.4` Specification | Source Reference | Verification Method | Parity Status |
|---|---|---|---|---|---|
| `PAR-PRES-01` | Collapsed-by-default group state | Newly discovered folder groups stay collapsed until explicitly toggled open by the user; previously user-expanded groups remain expanded across refreshes | `src/presentation_state.py:17-36`, `src/app.py:566-571`, `tests/test_refresh_modes.py:45-56` | Unit + UI Behavioral | Verified |
| `PAR-PRES-02` | 3-chip summary limit | `summarize_port_chips(ports, limit=3)` renders at most 3 `:port` chips per collapsed group header | `src/presentation_state.py:12-14`, `src/app.py:75-76,986`, `tests/test_refresh_modes.py:58-65` | Unit + UI Behavioral | Verified |
| `PAR-PRES-03` | Group key & title derivation | Group path: `project_root or cwd or exe_path` (parent dir if regular file). Group key: `key_path.casefold()` or `f"unresolved:{display_name.casefold()}"`. Title: `project_name` (if non-empty and `!= "Unknown"`), else `basename(group_path) or group_path`, else `process_name or "Easy Localhost"` | `src/app.py:534-550,1312-1328` | Unit + Behavioral E2E | Partial |
| `PAR-PRES-04` | Port sorting inside groups & lists | Ordered by `(status_priority, process_name.lower(), port)` where `ACTIVE=0, LISTENING=1, ZOMBIE=2, UNKNOWN=3` | `src/app.py:500,552-553,1331-1342` | Unit + Behavioral E2E | Verified |
| `PAR-PRES-05` | Group sorting | Ordered by `(0 if active_count > 0 else 1, -active_count, -len(ports), title.casefold(), path.casefold())` | `src/app.py:555-564` | Unit + Behavioral E2E | Verified |
| `PAR-PRES-06` | Expand / Collapse global controls | `Expand` expands all current groups immediately; `Collapse` clears `expanded_groups` immediately | `src/app.py:267-294,437-450` | UI Behavioral | Verified |

---

## 7. Visual Design System, Palette & Window Behavior (`src/app.py`)

| ID | Visual / Window Rule | Exact `v3.0.4` Specification | Source Reference | Verification Method | Parity Status |
|---|---|---|---|---|---|
| `PAR-UI-01` | Color palette hex codes (Graphite & Lime) | `CANVAS="#000000"`, `SURFACE="#0C0F12"`, `SURFACE_ELEVATED="#13181E"`, `SURFACE_CARD="#171D24"`, `SURFACE_ROW="#1C232B"`, `SURFACE_ROW_ALT="#181F27"`, `SURFACE_TINT="#202833"`, `BORDER="#2A333D"`, `BORDER_STRONG="#3A4652"`, `TEXT="#F3F6F8"`, `TEXT_SOFT="#A6B1BC"`, `TEXT_MUTED="#7D8996"`, `ACCENT="#C7F36B"`, `ACCENT_HOVER="#D9FF90"`, `ACCENT_DEEP="#253116"`, `WARNING="#D6A85F"`, `WARNING_DEEP="#2C2417"`, `DANGER="#D96B5F"`, `DANGER_DEEP="#2C1918"`, `UNKNOWN="#5D6873"`, `UNKNOWN_DEEP="#161C22"` | `src/app.py:31-51` | UI Token Audit + Screenshot | Partial |
| `PAR-UI-02` | Status badge labels & colors | `ACTIVE`: `("Active", #C7F36B, #253116)`, `LISTENING`: `("Listening", #D6A85F, #2C2417)`, `ZOMBIE`: `("Stuck", #D96B5F, #2C1918)`, `UNKNOWN`: `("Unknown", #5D6873, #161C22)` | `src/app.py:53-58` | UI Behavioral | Partial |
| `PAR-UI-03` | Window geometry & minimum size | `minsize(460, 520)`. Default width `min(560, max(500, screen_w - 64))`, height `min(760, max(640, screen_h - 64))`, docked top-right (`x = max(screen_w - width - 18, 18), y = 18`) | `src/app.py:105-106,803-809` | UI Behavioral | Partial |
| `PAR-UI-04` | Always-on-top default & toggle | Starts `always_on_top = True` (`-topmost` enabled, button `"Pinned"` primary); clicking toggles to `False` (`"Unpinned"` secondary) with footer confirmation | `src/app.py:107,111,383-395,414-420` | UI Behavioral | Verified |
| `PAR-UI-05` | Header composition & F5 shortcut | Monogram `EL` brand icon (`30x30`), title `"Easy Localhost"`, version chip `"v3.0.4"`, subtitle `"Collapsed folders. Fast localhost actions."`, `Pinned`/`Unpinned`, `Reload` (also triggered by `<F5>`), and `Refresh: <mode>` cycle button | `src/app.py:141,154-245` | UI Behavioral | Partial |
| `PAR-UI-06` | Summary bar format | Left: `"{groups} folders \| {ports} localhost \| {active} active \| {elapsed_ms:.0f} ms"`; Right: `Expand`, `Collapse`, `"Updated HH:MM:SS"` | `src/app.py:246-306,508-519` | UI Behavioral | Verified |
| `PAR-UI-07` | Collapsed & expanded group card layout | Corner radius `18`, border `ACCENT` if expanded+active else `BORDER_STRONG`/`BORDER`; toggle `+`/`-` pill (`26x26`), group title (`14pt`), `"{N} ports / {M} active"` pill, truncated path (`max_length=56` or `"No folder resolved"`), up to 3 `:port` chips (`Consolas 9 bold`), `Folder` button (`disabled` if no path); whole header clickable | `src/app.py:893-1021` | UI Behavioral | Partial |
| `PAR-UI-08` | Expanded `PortCard` row layout | `94px` height, zebra `SURFACE_ROW` / `SURFACE_ROW_ALT`, left `4px` status stripe, `:port` badge (`Consolas 16 bold`), process name ellipsized, `"PID {pid} \| {status}[ \| HTTP {code}]"`, `"File: {path}"` (when `command_file_path` exists) or `"Path: {path}"` or `"No source path resolved"`, buttons `Open`, `Copy`, `Source`, `Close` | `src/app.py:1074-1244` | UI Behavioral | Partial |
| `PAR-UI-09` | Empty state card | `"No localhost detected"` + `"Launch a local dev server and it will appear here automatically."` inside `SURFACE_CARD` (`corner_radius=30`) | `src/app.py:605-612,739-766` | UI Behavioral | Partial |
| `PAR-UI-10` | Footer status messages | Startup `"Ready"`, scanning `"Scanning localhost ports..."`, active `"Watching {N} ports in {G} folders. Refresh: {mode}."`, empty `"No localhost processes detected. Refresh: {mode}."`, plus action feedback | `src/app.py:328-337,526-532,796-801` | UI Behavioral | Partial |
| `PAR-UI-11` | Scroll stability & incremental rendering | Signature diff skips DOM/widget rebuild when unchanged; defers auto-refresh repaints while scrolling (`0.45s` hold); restores scroll position cleanly; batched group/row rendering avoids main-thread UI freeze | `src/app.py:520-525,624-727,811-843` | UI Performance E2E | Partial |

---

## 8. User Actions (`src/actions.py`, `src/app.py`)

| ID | Action | Exact `v3.0.4` Specification | Source Reference | Verification Method | Parity Status |
|---|---|---|---|---|---|
| `PAR-ACT-01` | `Open` (`open_in_browser`) | Validates `1 <= port <= 65535`; constructs `http://localhost:{port}`; prefers Chrome (`%ProgramFiles%`, `%ProgramFiles(x86)%`, `%LocalAppData%` `\Google\Chrome\Application\chrome.exe`), else system default browser; returns `ActionResult` shown in footer | `src/actions.py:33-56,122-152`, `src/app.py:768-769` | Behavioral E2E (mocked launcher) | Partial |
| `PAR-ACT-02` | `Copy` (clipboard) | Copies `http://localhost:{port}` to system clipboard and sets footer `"Copied http://localhost:{port}"` | `src/app.py:771-774` | UI Behavioral | Verified |
| `PAR-ACT-03` | `Source` / `Folder` (`open_in_folder`) | On row uses `port_info.launch_path` (`project_root or cwd or exe_path`); on group header uses `group.path`. Opens directory (or `dirname(file)`) in Windows Explorer; returns clear failure message if missing or nonexistent | `src/actions.py:59-74`, `src/app.py:776-780` | Behavioral E2E (mocked shell open) | Partial |
| `PAR-ACT-04` | `Close` (`kill_process_tree`) + confirmation | UI shows confirmation modal `"Close localhost"` / `"Close {process_name} on :{port}?"` before terminating. Validates `pid > 0`; terminates recursive children then parent; waits up to `3s`; force-kills remaining survivors; handles `NoSuchProcess` (`success=True`) and `AccessDenied` (admin hint); triggers immediate refresh on success | `src/actions.py:77-120`, `src/app.py:782-795` | Behavioral E2E (real temp process tree) | Partial |

---

## 9. Existing `v3.0.4` Test Coverage Baseline (`tests/*.py`)

| Test File | Test Cases | Coverage Scope | Observed Result (`2fbc036`) |
|---|---|---|---|
| `tests/test_project_mapper.py` | 4 tests | Git origin URL name, upward `package.json` walk, `cwd` over `node_modules`, command file project override | 4/4 PASS |
| `tests/test_refresh_modes.py` | 6 tests | `RefreshMode` cycle order, interval ms, `AppState` strings, collapsed-by-default group state, 3-chip limit, `source_display_path` exact command file preference | 6/6 PASS |
| `tests/test_scanner.py` | 2 tests | `_infer_working_directory` existing dir arg & existing file arg parent | 2/2 PASS |
| **Total** | **12 tests** | Core pure logic & mapper heuristics (no live GUI, action, or health-checker E2E tests in Python baseline) | **12/12 PASS (`0.023s`)** |

## 10. Verification evidence and remaining gaps

| Area | Evidence and limits |
|---|---|
| Package and metadata | The release EXE carries the expected product and company names, version, icon, GUI subsystem, and the `asInvoker` and `PerMonitorV2` manifest settings. With only the EXE in a temporary directory and a System32-only `PATH`, the smoke test passed, wrote a local log, and the desktop opened as a topmost `Easy Localhost 4.0.0` window. The installed preview package includes five verified hashes and a CycloneDX SBOM with 293 components. The window, header and tray use the 128 px PNG frame from the source ICO through embedded resources. |
| Models and refresh | The [Python comparison](../crates/easy-monitor/tests/parity_e2e.rs) checks refresh order, strings, defaults, and path and command helpers. The [coordinator tests](../crates/easy-monitor/src/coordinator.rs) check delivery at 7 seconds when visible, 10 seconds in the tray, fixed 5 seconds and manual requests. Rust `PortInfo` compares full records and carries a creation timestamp alongside the PID. Legacy equality and hashing follow the `(port, pid)` pair. |
| Scanning and projects | The Python comparisons cover scan filtering and ordering, disappearing processes, metadata, CWD inference, and project mapping fixtures. The installed CLI detected a real Debian WSL2 loopback fixture as `wslrelay.exe`, reported `wsl2_relay`, and recorded HTTP 204. The protected preview matched a real Docker Desktop 29.0.1 loopback listener to its container and Compose project, recorded HTTP 200, and returned an empty host project path. Rust deduplicates per port and PID, and can retain the known executable name for inaccessible processes. The lenient scanner handles table access denial. Other table errors propagate. Mapping tests exercise representative markers and cache limits. They do not exhaust the marker and path combinations. |
| Health | Real loopback fixtures cover HTTP responses, unreachable and non-HTTP ports, and the three-stage scan. The [health tests](../crates/easy-localhost/src/health.rs) verify the concurrency cap and timeout handling. IPv6 loopback, the shared timeout budget, and the separate classification of a stalled HTTP probe follow the v4 behavior. |
| Grouping and desktop | The Python comparison exercises both production grouping implementations. [Presentation tests](../crates/easy-ui/src/lib.rs) cover chip limits, palette tokens, and reuse of the port view model on unchanged records. The [desktop interaction tests](../crates/easy-ui/tests/localhost_interactions.rs) drive the production UI through Expand and Collapse and check the space between controls, counters and port chips at 460 px. A native screenshot at 460 × 575 confirms the summary wraps and the long fixture path leaves space for three chips and the Folder button. Native Windows testing exercised the pin toggle, restored Manual, Technical and Unpinned preferences, and reached the TCP, HTTP and source columns by horizontal scrolling with the footer visible in a 500 × 575 window. Moving the window between 1920 × 1080 and 2560 × 1440 displays preserved its geometry at 96 DPI on both. Mixed-DPI movement, vertical scroll position under changing results, legacy path normalization and Unicode casefold still need broader coverage. |
| Actions | The Chrome search and loopback URL validation are covered by [app tests](../crates/easy-app/src/tests.rs). The desktop interaction test verifies the browser and Explorer commands, the exact `CopyText` URL sent to egui's platform layer, and the request to preview the current process identity. The installed preview put the exact URL on the Windows clipboard and opened the fixture in Chrome, whose request reached the local server. In the native Windows preview, cancelling the close left a temporary Python listener alive. Confirming the same preview ended that listener and wrote its process identity to the audit log, which recorded one termination, one protected skip and zero failures. Explorer folder selection still needs a native check. |
