"""Measure Windows v3.0.4 and v4.0.0 on the same host and loopback workloads."""

import argparse
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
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
PYTHON_SCAN = """
import json
from controller import LocalhostController
result = LocalhostController().refresh()
print(json.dumps({"elapsed_ms": result.elapsed_ms, "port_count": len(result.ports)}))
"""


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
    scenarios = {
        "ambient": (0, 0, 0, 0),
        "8_listeners": (6, 2, 0, 0),
        "50_steady": (40, 10, 0, 0),
        "50_with_timeouts": (40, 0, 10, 0),
        "50_with_churn": (40, 10, 0, 4),
    }
    results = {}
    for label, loads in scenarios.items():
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


def gui_sample(command, env):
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
            time.sleep(4)
            memory = process.memory_info()
            uss = process.memory_full_info().uss
            one_core_percent = process.cpu_percent(interval=7.0)
            mib = 1024**2
            return (startup_ms, uss / mib, memory.private / mib, memory.rss / mib, one_core_percent)
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=10)


def desktop(env, trials, compare_rust_dir):
    commands = {
        "v3": [sys.executable, ROOT / "src" / "main.py"],
        "v4": [RELEASE / "EasyLocalhost.exe"],
    }
    if compare_rust_dir:
        commands["previous_rust"] = [compare_rust_dir / "EasyLocalhost.exe"]
    samples = {version: [] for version in commands}
    for trial in range(trials):
        for version in trial_order(commands, trial):
            samples[version].append(gui_sample(commands[version], env))
    names = ("visible_ms", "uss_mib", "private_mib", "rss_mib", "cpu_one_core_percent")
    return {
        version: {metric: describe([row[i] for row in rows]) for i, metric in enumerate(names)}
        for version, rows in samples.items()
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan-trials", type=int, default=12)
    parser.add_argument("--gui-trials", type=int, default=3)
    parser.add_argument("--compare-rust-dir", type=Path, help="directory with an earlier release build")
    args = parser.parse_args()
    if args.scan_trials < 0 or args.gui_trials < 0 or not (args.scan_trials or args.gui_trials):
        parser.error("trial counts must be non-negative and at least one must be positive")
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
            results["desktop"] = desktop(env, args.gui_trials, compare_rust_dir)
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
