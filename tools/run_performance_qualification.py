#!/usr/bin/env python3
"""Measure repeatable latency and peak-memory budgets on an attested host."""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import hashlib
import json
import math
import os
import pathlib
import platform
import statistics
import subprocess
import tempfile
import time

from qualification_common import load_source_commits


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def peak_rss_windows(process: subprocess.Popen[bytes]) -> int:
    class Counters(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_uint32), ("PageFaultCount", ctypes.c_uint32),
            ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
            ("PrivateUsage", ctypes.c_size_t),
        ]
    counters = Counters()
    counters.cb = ctypes.sizeof(counters)
    ok = ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(int(process._handle)), ctypes.byref(counters), counters.cb)  # type: ignore[attr-defined]
    return int(counters.PeakWorkingSetSize) if ok else 0


def peak_rss_linux(pid: int) -> int:
    try:
        for line in pathlib.Path(f"/proc/{pid}/status").read_text(encoding="ascii").splitlines():
            if line.startswith(("VmHWM:", "VmRSS:")):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def measure(command: list[str], timeout: float) -> tuple[float, float, dict[str, object]]:
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        started = time.perf_counter()
        process = subprocess.Popen(command, stdout=stdout, stderr=stderr)
        peak = 0
        deadline = started + timeout
        while process.poll() is None:
            peak = max(peak, peak_rss_windows(process) if os.name == "nt" else peak_rss_linux(process.pid))
            if time.perf_counter() >= deadline:
                process.kill()
                process.wait()
                raise RuntimeError(f"benchmark timed out: {' '.join(command)}")
            time.sleep(0.001)
        elapsed = time.perf_counter() - started
        peak = max(peak, peak_rss_windows(process) if os.name == "nt" else peak)
        stdout.seek(0)
        stderr.seek(0)
        output = stdout.read().decode("utf-8", "replace")
        error = stderr.read().decode("utf-8", "replace")
        if process.returncode != 0:
            raise RuntimeError(f"command failed ({process.returncode}): {' '.join(command)}\n{error}")
        try:
            document = json.loads(output)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"benchmark emitted invalid JSON: {exc}") from exc
        if not isinstance(document, dict) or peak <= 0:
            raise RuntimeError("benchmark did not emit an object or measurable peak RSS")
        return elapsed, peak / (1024 * 1024), document


def median(values: list[float]) -> float:
    if not values or any(not math.isfinite(value) or value < 0 for value in values):
        raise ValueError("benchmark samples are invalid")
    return float(statistics.median(values))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xair", type=pathlib.Path, required=True)
    parser.add_argument("--fixture", type=pathlib.Path, required=True)
    parser.add_argument("--fixture-manifest", type=pathlib.Path, required=True)
    parser.add_argument("--cache", type=pathlib.Path, required=True)
    parser.add_argument("--sym-benchmark", type=pathlib.Path, required=True)
    parser.add_argument("--baseline", type=pathlib.Path, required=True)
    parser.add_argument("--baseline-sha256", required=True)
    parser.add_argument("--host-id", required=True)
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--source-commits", type=pathlib.Path, required=True)
    args = parser.parse_args()
    if args.repetitions < 3 or args.timeout <= 0:
        parser.error("at least three repetitions and a positive timeout are required")
    try:
        fixture_manifest = json.loads(args.fixture_manifest.read_text(encoding="utf-8"))
        commits = load_source_commits(args.source_commits)
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        if sha256(args.baseline) != args.baseline_sha256.lower():
            raise ValueError("performance baseline hash does not match the approved SHA-256")
        host = {"platform": platform.platform(), "machine": platform.machine(), "processor": platform.processor()}
        host_fingerprint = hashlib.sha256(json.dumps(host, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        fixture_record = next(item for item in fixture_manifest["fixtures"] if item["path"] == args.fixture.name)
        fixture_hash = sha256(args.fixture)
        if fixture_record.get("sha256") != fixture_hash or fixture_record.get("bytes") != args.fixture.stat().st_size or int(fixture_record.get("instructions", 0)) < 100_000 or args.fixture.stat().st_size < 10 * 1024 * 1024:
            raise ValueError("benchmark fixture does not match its 10 MiB/100k manifest")
        if baseline.get("schema") != 2 or baseline.get("host_id") != args.host_id or baseline.get("host_fingerprint") != host_fingerprint or baseline.get("fixture_sha256") != fixture_hash:
            raise ValueError("baseline host or fixture does not match this qualification run")
        baseline_metrics = baseline["metrics"]
    except (OSError, ValueError, KeyError, StopIteration, json.JSONDecodeError, TypeError) as exc:
        parser.error(str(exc))

    xair = str(args.xair.resolve())
    fixture = str(args.fixture.resolve())
    sym = str(args.sym_benchmark.resolve())
    cache = args.cache.resolve()
    graph_samples: list[tuple[float, float]] = []
    balanced_samples: list[tuple[float, float]] = []
    cached_samples: list[tuple[float, float]] = []
    sym_samples: list[tuple[float, float, dict[str, object]]] = []
    try:
        measure([xair, "analyze", "--json", "--fast", "--graph-only", fixture], args.timeout)
        for _ in range(args.repetitions):
            graph_time, graph_peak, _ = measure([xair, "analyze", "--json", "--fast", "--graph-only", fixture], args.timeout)
            graph_samples.append((graph_time, graph_peak))
            cache.unlink(missing_ok=True)
            balanced_time, balanced_peak, _ = measure([xair, "analyze", "--json", "--balanced", "--cache", str(cache), fixture], args.timeout)
            balanced_samples.append((balanced_time, balanced_peak))
            cached_time, cached_peak, cached = measure([xair, "analyze", "--json", "--balanced", "--cache", str(cache), fixture], args.timeout)
            if cached.get("cache_hit") is not True:
                raise RuntimeError("cached benchmark did not use the cache")
            cached_samples.append((cached_time, cached_peak))
            sym_time, sym_peak, symbolic = measure([sym, "--json"], args.timeout)
            sym_samples.append((sym_time, sym_peak, symbolic))
    except (OSError, RuntimeError, ValueError) as exc:
        parser.error(str(exc))
    if any(item[2].get("states_processed") != 2000 or item[2].get("clone_without_writes_near_o1") is not True for item in sym_samples):
        parser.error("symbolic benchmark did not prove O(1) cloning and exactly 2,000 processed states")
    explore_seconds = [float(item[2].get("explore_ms", -1)) / 1000.0 for item in sym_samples]
    report = {
        "schema": 2, "generator": "xair-run-performance-qualification/2",
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "host_id": args.host_id,
        "host": host, "host_fingerprint": host_fingerprint,
        "host_matches_baseline": True, "artifacts_match_baseline": True,
        "artifact_hashes": {"xair": sha256(args.xair), "sym_benchmark": sha256(args.sym_benchmark), "fixture": fixture_hash, "baseline": sha256(args.baseline)},
        "source_commits": commits,
        "benchmark_profile": {
            "graph": "fast-graph-only", "balanced": "balanced-cold-cache",
            "cached": "balanced-warm-cache", "symbolic_states": 2000,
            "timeout_seconds": args.timeout,
        },
        "repetitions": args.repetitions,
        "graph_10mib_seconds": median([item[0] for item in graph_samples]),
        "graph_10mib_peak_mib": max(item[1] for item in graph_samples),
        "balanced_seconds": median([item[0] for item in balanced_samples]),
        "balanced_peak_mib": max(item[1] for item in balanced_samples),
        "cached_seconds": median([item[0] for item in cached_samples]),
        "cached_peak_mib": max(item[1] for item in cached_samples),
        "clone_without_writes_near_o1": True,
        "states_processed": 2000,
        "explore_2000_seconds": median(explore_seconds),
        "explore_2000_peak_mib": max(item[1] for item in sym_samples),
        "samples": {
            "graph": graph_samples, "balanced": balanced_samples, "cached": cached_samples,
            "symbolic": [{"process_seconds": item[0], "peak_mib": item[1], "result": item[2]} for item in sym_samples],
        },
    }
    regression_keys = (
        "graph_10mib_seconds", "graph_10mib_peak_mib", "balanced_seconds",
        "balanced_peak_mib", "cached_seconds", "explore_2000_seconds", "explore_2000_peak_mib",
    )
    try:
        report["regression_within_10_percent"] = all(float(report[key]) <= float(baseline_metrics[key]) * 1.10 for key in regression_keys)
    except (KeyError, TypeError, ValueError) as exc:
        parser.error(f"baseline metrics are incomplete: {exc}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    passed = (
        report["graph_10mib_seconds"] <= 1.0 and report["graph_10mib_peak_mib"] <= 150.0
        and report["balanced_seconds"] <= 5.0 and report["balanced_peak_mib"] <= 512.0
        and report["cached_seconds"] <= 0.250 and report["explore_2000_seconds"] <= 10.0
        and report["explore_2000_peak_mib"] <= 1024.0 and report["regression_within_10_percent"]
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
