"""Measure Windows v3.0.4 and v4.0.0 on the same host and loopback workloads."""

import argparse
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import queue
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

import psutil


ROOT = Path(__file__).resolve().parents[1]
RELEASE = ROOT / "target" / "release"
# Wait for Windows to cancel pending graphics or I/O work after ending a trial.
DESKTOP_EXIT_TIMEOUT_SECONDS = 45
PYTHON_SCAN = """
import json
from controller import LocalhostController
result = LocalhostController().refresh()
print(json.dumps({"elapsed_ms": result.elapsed_ms, "port_count": len(result.ports)}))
"""
PYTHON_ISOLATED = """
import json
import sys
import psutil
from controller import LocalhostController

pid, trials = map(int, sys.argv[1:])
connections = psutil.net_connections
psutil.net_connections = lambda **kwargs: (
    [item for item in connections(**kwargs) if item.pid == pid] if pid else []
)
controller = LocalhostController()
controller.refresh()
samples = []
for _ in range(trials):
    result = controller.refresh()
    samples.append((result.elapsed_ms, len(result.ports)))
print(json.dumps(samples))
"""
RENDER_MARKER = "EASY_LOCALHOST_FIRST_SCAN_PAINT"
PYTHON_RENDER = f"""
from app import EasyLocalhostApp

class BenchApp(EasyLocalhostApp):
    paint_scheduled = False

    def _render_group_batch(self, groups, start_index, restore_scroll):
        super()._render_group_batch(groups, start_index, restore_scroll)
        if self.app_state.total_scans and not self.render_job and not self.paint_scheduled:
            self.paint_scheduled = True
            self.after_idle(lambda: print("{RENDER_MARKER}", flush=True))

BenchApp().mainloop()
"""
SCENARIOS = {
    "ambient": (0, 0, 0, 0),
    "8_listeners": (6, 2, 0, 0),
    "50_steady": (40, 10, 0, 0),
    "50_with_timeouts": (40, 0, 10, 0),
    "50_with_churn": (40, 10, 0, 4),
}


def describe(samples):
    p95 = statistics.quantiles(samples, n=100, method="inclusive")[94] if len(samples) > 1 else samples[0]
    return {"p50": round(statistics.median(samples), 3), "p95": round(p95, 3)}


def listen():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(32)
    return server


def serve(server, kind, stop):
    with server:
        server.settimeout(0.1)
        pending = []
        try:
            while not stop.is_set():
                now = time.monotonic()
                while pending and pending[0][0] <= now:
                    pending.pop(0)[1].close()
                try:
                    client, _ = server.accept()
                except TimeoutError:
                    continue
                if kind == "silent":
                    pending.append((time.monotonic() + 1.0, client))
                    continue
                with client:
                    client.settimeout(0.2)
                    try:
                        if kind == "http" and client.recv(4096):
                            client.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    except (TimeoutError, ConnectionError):
                        pass
        finally:
            for _, client in pending:
                client.close()


def churn(stop, index, counters):
    while not stop.is_set():
        with listen():
            stop.wait(0.002)
        counters[index] += 1


@contextmanager
def workload(http, tcp, silent, churn_workers):
    stop = threading.Event()
    threads = []
    counters = [0] * churn_workers
    try:
        for kind, count in (("http", http), ("tcp", tcp), ("silent", silent)):
            for _ in range(count):
                server = listen()
                threads.append(threading.Thread(target=serve, args=(server, kind, stop)))
                threads[-1].start()
        for index in range(churn_workers):
            threads.append(threading.Thread(target=churn, args=(stop, index, counters)))
            threads[-1].start()
        yield counters
    finally:
        stop.set()
        for thread in threads:
            thread.join()


def trial_order(commands, trial):
    versions = list(commands)
    offset = trial % len(versions)
    return versions[offset:] + versions[:offset]


def scans(env, trials, compare_rust_dir):
    commands = {
        "v3": [sys.executable, "-c", PYTHON_SCAN],
        "v4": [RELEASE / "easy-localhost.exe", "projects", "scan", "--json"],
    }
    if compare_rust_dir:
        commands["previous_rust"] = [
            compare_rust_dir / "easy-localhost.exe", "projects", "scan", "--json"
        ]
    results = {}
    for label, loads in SCENARIOS.items():
        rows = {version: [] for version in commands}
        with workload(*loads) as counters:
            for trial in range(trials):
                for version in trial_order(commands, trial):
                    started = time.perf_counter()
                    output = subprocess.run(
                        commands[version],
                        cwd=ROOT,
                        env=env,
                        check=True,
                        capture_output=True,
                        timeout=30,
                    )
                    elapsed = (time.perf_counter() - started) * 1000
                    report = json.loads(output.stdout)
                    rows[version].append((report["elapsed_ms"], elapsed, report["port_count"]))
        results[label] = {
            version: {
                "scan_ms": describe([row[0] for row in samples]),
                "process_wall_ms": describe([row[1] for row in samples]),
                "ports_min_max": [min(row[2] for row in samples), max(row[2] for row in samples)],
            }
            for version, samples in rows.items()
        }
        results[label]["churn_total"] = sum(counters)
    return results


def isolated_scans(env, trials):
    runner = RELEASE / "examples" / "isolated_scan.exe"
    commands = {"v3": [sys.executable, "-c", PYTHON_ISOLATED], "v4": [runner]}
    results = {}
    for index, (label, loads) in enumerate(SCENARIOS.items()):
        pid = os.getpid() if any(loads) else 0
        with workload(*loads) as counters:
            rows = {}
            for version in trial_order(commands, index):
                result = subprocess.run(
                    [*commands[version], str(pid), str(trials)],
                    cwd=ROOT, env=env, check=True, capture_output=True, timeout=max(30, trials * 3),
                )
                rows[version] = json.loads(result.stdout)
        results[label] = {
            version: {
                "scan_ms": describe([row[0] for row in samples]),
                "ports_min_max": [min(row[1] for row in samples), max(row[1] for row in samples)],
            }
            for version, samples in rows.items()
        }
        results[label]["churn_total"] = sum(counters)
    return results


def first_render_sample(command, env):
    started = time.perf_counter()
    with subprocess.Popen(
        command, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, creationflags=subprocess.CREATE_NO_WINDOW,
    ) as child:
        rendered = queue.Queue()

        def watch_output():
            for line in child.stdout:
                if line.strip() == RENDER_MARKER:
                    rendered.put(time.perf_counter())
                    return
            rendered.put(None)

        reader = threading.Thread(target=watch_output)
        reader.start()
        try:
            painted = rendered.get(timeout=25)
            if painted is None:
                raise RuntimeError(f"No first scan paint marker from {command[0]}")
            return (painted - started) * 1000
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=DESKTOP_EXIT_TIMEOUT_SECONDS)
            reader.join()


def first_render(env, trials, rust_exe):
    commands = {"v3": [sys.executable, "-c", PYTHON_RENDER], "v4": [rust_exe]}
    samples = {version: [] for version in commands}
    with workload(*SCENARIOS["8_listeners"]):
        for trial in range(trials):
            for version in trial_order(commands, trial):
                samples[version].append(first_render_sample(commands[version], env))
    return {version: describe(rows) for version, rows in samples.items()}


def visible_window(pid):
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    found = False

    @callback
    def visit(hwnd, _):
        nonlocal found
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and user32.IsWindowVisible(hwnd):
            title = ctypes.create_unicode_buffer(256)
            user32.GetWindowTextW(hwnd, title, len(title))
            found = title.value.startswith("Easy Localhost")
        return not found

    user32.EnumWindows.argtypes = (callback, wintypes.LPARAM)
    user32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    user32.IsWindowVisible.argtypes = (wintypes.HWND,)
    user32.GetWindowTextW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
    user32.EnumWindows(visit, 0)
    return found


def gui_sample(command, env, settle_seconds, cpu_seconds):
    started = time.perf_counter()
    with subprocess.Popen(
        command,
        cwd=ROOT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW,
    ) as child:
        try:
            deadline = started + 20
            while not visible_window(child.pid):
                if child.poll() is not None or time.perf_counter() > deadline:
                    raise RuntimeError(f"No visible GUI from {command[0]} (status {child.poll()})")
                time.sleep(0.01)
            startup_ms = (time.perf_counter() - started) * 1000
            process = psutil.Process(child.pid)
            time.sleep(settle_seconds)
            memory = process.memory_info()
            uss = process.memory_full_info().uss
            one_core_percent = process.cpu_percent(interval=cpu_seconds)
            mib = 1024**2
            return (startup_ms, uss / mib, memory.private / mib, memory.rss / mib, one_core_percent)
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=DESKTOP_EXIT_TIMEOUT_SECONDS)


def desktop(env, trials, compare_rust_dir, settle_seconds, cpu_seconds):
    commands = {
        "v3": [sys.executable, ROOT / "src" / "main.py"],
        "v4": [RELEASE / "EasyLocalhost.exe"],
    }
    if compare_rust_dir:
        commands["previous_rust"] = [compare_rust_dir / "EasyLocalhost.exe"]
    samples = {version: [] for version in commands}
    for trial in range(trials):
        for version in trial_order(commands, trial):
            samples[version].append(gui_sample(commands[version], env, settle_seconds, cpu_seconds))
    names = ("visible_ms", "uss_mib", "private_mib", "rss_mib", "cpu_one_core_percent")
    return {
        version: {metric: describe([row[i] for row in rows]) for i, metric in enumerate(names)}
        for version, rows in samples.items()
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan-trials", type=int, default=12)
    parser.add_argument("--gui-trials", type=int, default=3)
    parser.add_argument("--gui-settle-seconds", type=int, default=4)
    parser.add_argument("--gui-cpu-seconds", type=int, default=7)
    parser.add_argument("--isolated-trials", type=int, default=0)
    parser.add_argument("--render-trials", type=int, default=0)
    parser.add_argument(
        "--render-rust-exe", type=Path,
        default=ROOT / "target" / "benchmark-render" / "release" / "EasyLocalhost.exe",
    )
    parser.add_argument("--compare-rust-dir", type=Path, help="directory with an earlier release build")
    args = parser.parse_args()
    trials = (args.scan_trials, args.gui_trials, args.isolated_trials, args.render_trials)
    if min(trials) < 0 or max(trials) == 0:
        parser.error("trial counts must be non-negative and at least one must be positive")
    if args.gui_settle_seconds < 0 or args.gui_cpu_seconds < 1:
        parser.error("GUI settle time must be non-negative and CPU sampling time must be positive")
    compare_rust_dir = args.compare_rust_dir
    if compare_rust_dir:
        compare_rust_dir = compare_rust_dir.resolve()
        binaries = ("EasyLocalhost.exe", "easy-localhost.exe")
        if not all((compare_rust_dir / name).is_file() for name in binaries):
            parser.error("--compare-rust-dir must contain both Windows release executables")

    with tempfile.TemporaryDirectory(prefix="easy-localhost-bench-") as data_dir:
        env = os.environ | {
            "LOCALAPPDATA": data_dir,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(ROOT / "src"),
        }
        results = {}
        if args.scan_trials:
            results["scans"] = scans(env, args.scan_trials, compare_rust_dir)
        if args.gui_trials:
            results["desktop"] = desktop(
                env, args.gui_trials, compare_rust_dir, args.gui_settle_seconds, args.gui_cpu_seconds,
            )
        if args.isolated_trials:
            results["isolated"] = isolated_scans(env, args.isolated_trials)
        if args.render_trials:
            results["first_render_ms"] = first_render(env, args.render_trials, args.render_rust_exe.resolve())
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
