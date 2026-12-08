"""Measure desktop responsiveness, handles and memory during a long Windows run."""

import argparse
import csv
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

import psutil


def load_workload():
    script = Path(__file__).with_name("benchmark-wave3.py")
    spec = importlib.util.spec_from_file_location("localhost_benchmark", script)
    benchmark = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(benchmark)
    return benchmark.workload


def desktop_window(user32, pid):
    callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    found = None

    @callback
    def visit(hwnd, _):
        nonlocal found
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and user32.IsWindowVisible(hwnd):
            title = ctypes.create_unicode_buffer(128)
            user32.GetWindowTextW(hwnd, title, len(title))
            if title.value.startswith("Easy Localhost "):
                found = hwnd
        return found is None

    user32.EnumWindows.argtypes = (callback, wintypes.LPARAM)
    user32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    user32.IsWindowVisible.argtypes = (wintypes.HWND,)
    user32.GetWindowTextW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
    user32.EnumWindows(visit, 0)
    return found


def wait_for_window(user32, child):
    deadline = time.monotonic() + 25
    while child.poll() is None and time.monotonic() < deadline:
        if hwnd := desktop_window(user32, child.pid):
            return hwnd
        time.sleep(0.1)
    raise RuntimeError(f"The candidate did not show a window (exit status {child.poll()})")


def response_ms(user32, hwnd):
    user32.SendMessageTimeoutW.argtypes = (
        wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
        wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t),
    )
    user32.SendMessageTimeoutW.restype = ctypes.c_ssize_t
    result = ctypes.c_size_t()
    started = time.perf_counter()
    # WM_NULL exercises the desktop message loop without injecting user input.
    if not user32.SendMessageTimeoutW(hwnd, 0, 0, 0, 3, 2000, ctypes.byref(result)):
        raise RuntimeError("The desktop message loop did not respond within two seconds")
    return (time.perf_counter() - started) * 1000


def monitor(child, duration, interval, writer, stream):
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    hwnd = wait_for_window(user32, child)
    process = psutil.Process(child.pid)
    process.cpu_percent()
    started = time.monotonic()
    rows = []
    for index in range(math.ceil(duration / interval) + 1):
        if index:
            time.sleep(interval)
        if child.poll() is not None:
            raise RuntimeError(f"The desktop exited during sampling (status {child.returncode})")
        elapsed = time.monotonic() - started
        latency = response_ms(user32, hwnd)
        memory = process.memory_full_info()
        row = {
            "utc": datetime.now(timezone.utc).isoformat(),
            "elapsed_s": round(elapsed, 3),
            "handles": process.num_handles(),
            "threads": process.num_threads(),
            "rss_bytes": memory.rss,
            "uss_bytes": memory.uss,
            "private_bytes": memory.private,
            "cpu_one_core_percent": process.cpu_percent() if index else None,
            "window_response_ms": round(latency, 3),
        }
        writer.writerow(row)
        stream.flush()
        rows.append(row)
    return rows


def summarize(rows, warmup):
    steady = [row for row in rows if row["elapsed_s"] >= warmup]
    first = steady[:5]
    last = steady[-5:]
    keys = ("handles", "threads", "rss_bytes", "uss_bytes", "private_bytes")
    return {
        "elapsed_s": rows[-1]["elapsed_s"],
        "samples": len(rows),
        "warmup_s": warmup,
        "initial_median": {key: statistics.median(row[key] for row in first) for key in keys},
        "final_median": {key: statistics.median(row[key] for row in last) for key in keys},
        "peak": {key: max(row[key] for row in steady) for key in keys},
        "max_window_response_ms": max(row["window_response_ms"] for row in steady),
        "max_sample_gap_s": round(max(
            right["elapsed_s"] - left["elapsed_s"] for left, right in zip(rows, rows[1:])
        ), 3),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, default=Path("dist/EasyLocalhost.exe"))
    parser.add_argument("--output", type=Path, required=True, help="New CSV path for the samples")
    parser.add_argument("--hours", type=float, default=4)
    parser.add_argument("--interval", type=float, default=60)
    parser.add_argument("--listeners", type=int, choices=(0, 8, 50), default=50)
    args = parser.parse_args()
    if not all(math.isfinite(n) and n > 0 for n in (args.hours, args.interval)):
        parser.error("--hours and --interval must be positive finite values")
    duration = args.hours * 3600
    binary = args.exe.resolve(strict=True)
    output = args.output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    http, tcp = {0: (0, 0), 8: (6, 2), 50: (40, 10)}[args.listeners]
    columns = (
        "utc", "elapsed_s", "handles", "threads", "rss_bytes", "uss_bytes", "private_bytes",
        "cpu_one_core_percent", "window_response_ms",
    )
    workload = load_workload()
    checksum = hashlib.sha256(binary.read_bytes()).hexdigest()
    with output.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        with tempfile.TemporaryDirectory(prefix="easy-localhost-soak-") as data:
            env = os.environ | {"LOCALAPPDATA": data}
            config = Path(data) / "EasyLocalhost" / "config.json"
            config.parent.mkdir()
            config.write_text(json.dumps({"version": 1, "always_on_top": False}), encoding="utf-8")
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = 4  # SW_SHOWNOACTIVATE
            try:
                with workload(http, tcp, 0, 0), subprocess.Popen(
                    [binary], cwd=binary.parent, env=env, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW, startupinfo=startup,
                ) as child:
                    try:
                        print(f"Monitoring PID {child.pid} with {args.listeners} fixture listeners", flush=True)
                        rows = monitor(child, duration, args.interval, writer, stream)
                    finally:
                        if child.poll() is None:
                            child.terminate()
                            child.wait(timeout=45)
            except Exception:
                logs = config.parent / "logs"
                if logs.is_dir():
                    diagnostics = output.with_suffix(".diagnostics")
                    try:
                        shutil.copytree(logs, diagnostics)
                        print(f"Saved isolated desktop logs to {diagnostics}", file=sys.stderr)
                    except OSError as error:
                        print(f"Desktop logs could not be copied: {error}", file=sys.stderr)
                raise
    summary = summarize(rows, warmup=min(600, duration / 4))
    summary.update({"exe_sha256": checksum, "fixture_listeners": args.listeners})
    summary_text = json.dumps(summary, indent=2)
    output.with_suffix(".json").write_text(summary_text + "\n", encoding="utf-8")
    print(summary_text)


if __name__ == "__main__":
    main()
