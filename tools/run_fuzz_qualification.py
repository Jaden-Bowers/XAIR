#!/usr/bin/env python3
"""Run instrumented libFuzzer targets and emit auditable CPU-time evidence."""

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
import subprocess
import time

from qualification_common import load_source_commits


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def corpus_digest(root: pathlib.Path) -> str:
    members: list[str] = []
    if root.is_dir():
        for path in root.rglob("*"):
            if path.is_file():
                members.append(sha256_file(path))
    return hashlib.sha256("\n".join(sorted(set(members))).encode("ascii")).hexdigest()


def sanitizer_instrumentation(path: pathlib.Path) -> list[str]:
    data = path.read_bytes()
    sanitizers: list[str] = []
    if any(marker in data for marker in (b"__asan_", b"AddressSanitizer", b"libclang_rt.asan")):
        sanitizers.append("address")
    if any(marker in data for marker in (b"__ubsan_", b"UndefinedBehaviorSanitizer", b"libclang_rt.ubsan")):
        sanitizers.append("undefined")
    return sanitizers


def parse_target(text: str) -> tuple[str, pathlib.Path]:
    name, separator, executable = text.partition("=")
    if not separator or not name or not executable:
        raise argparse.ArgumentTypeError("target must be NAME=EXECUTABLE")
    return name, pathlib.Path(executable).resolve()


def windows_process_cpu_seconds(process: subprocess.Popen[bytes]) -> float:
    class FileTime(ctypes.Structure):
        _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]

    creation, exit_time, kernel, user = FileTime(), FileTime(), FileTime(), FileTime()
    handle = ctypes.c_void_p(int(process._handle))  # type: ignore[attr-defined]
    if not ctypes.windll.kernel32.GetProcessTimes(handle, ctypes.byref(creation), ctypes.byref(exit_time), ctypes.byref(kernel), ctypes.byref(user)):
        raise OSError("GetProcessTimes failed")

    def seconds(value: FileTime) -> float:
        return (((int(value.high) << 32) | int(value.low)) / 10_000_000.0)

    return seconds(kernel) + seconds(user)


def run_target(
    name: str,
    executable: pathlib.Path,
    corpus_root: pathlib.Path,
    artifact_root: pathlib.Path,
    required_cpu_seconds: float,
    jobs: int,
    timeout_seconds: int,
    rss_limit_mb: int,
    malloc_limit_mb: int,
) -> dict[str, object]:
    corpus = corpus_root / name
    artifacts = artifact_root / name
    corpus.mkdir(parents=True, exist_ok=True)
    artifacts.mkdir(parents=True, exist_ok=True)
    instrumentation = sanitizer_instrumentation(executable)
    measured = 0.0
    executions = 0
    exit_codes: list[int] = []
    wall_started = time.time()
    input_corpus_sha256 = corpus_digest(corpus)
    unix_cpu_baseline = 0.0
    if os.name != "nt":
        import resource

        initial_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        unix_cpu_baseline = float(initial_usage.ru_utime + initial_usage.ru_stime)

    if set(instrumentation) == {"address", "undefined"}:
        while measured < required_cpu_seconds:
            remaining = required_cpu_seconds - measured
            wall_seconds = max(60, math.ceil(remaining / jobs * 1.08))
            processes: list[subprocess.Popen[bytes]] = []
            for worker in range(jobs):
                worker_corpus = corpus / f"worker-{worker}"
                worker_artifacts = artifacts / f"worker-{worker}"
                worker_corpus.mkdir(exist_ok=True)
                worker_artifacts.mkdir(exist_ok=True)
                command = [
                    str(executable),
                    f"-max_total_time={wall_seconds}",
                    f"-timeout={timeout_seconds}",
                    f"-rss_limit_mb={rss_limit_mb}",
                    f"-malloc_limit_mb={malloc_limit_mb}",
                    "-ignore_crashes=0", "-ignore_ooms=0", "-ignore_timeouts=0",
                    f"-artifact_prefix={worker_artifacts}{os.sep}",
                    str(worker_corpus), str(corpus),
                ]
                processes.append(subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
            for process in processes:
                process.wait()
                exit_codes.append(int(process.returncode))
                if os.name == "nt":
                    measured += windows_process_cpu_seconds(process)
            if os.name != "nt":
                import resource

                usage = resource.getrusage(resource.RUSAGE_CHILDREN)
                measured = float(usage.ru_utime + usage.ru_stime) - unix_cpu_baseline
            executions += len(processes)
            if any(code != 0 for code in exit_codes):
                break

    artifact_counts = {kind: 0 for kind in ("crash", "timeout", "oom", "leak", "other")}
    for path in artifacts.rglob("*"):
        if not path.is_file():
            continue
        classified = False
        for kind in artifact_counts:
            if kind != "other" and path.name.startswith(kind + "-"):
                artifact_counts[kind] += 1
                classified = True
                break
        if not classified:
            artifact_counts["other"] += 1
    return {
        "aggregate_cpu_hours": measured / 3600.0,
        "wall_hours": (time.time() - wall_started) / 3600.0,
        "process_runs": executions,
        "sanitizers": instrumentation,
        "executable_sha256": sha256_file(executable),
        "input_corpus_sha256": input_corpus_sha256,
        "output_corpus_sha256": corpus_digest(corpus),
        "exit_codes": exit_codes,
        "all_processes_exited_zero": bool(exit_codes) and all(code == 0 for code in exit_codes),
        "artifact_counts": artifact_counts,
        "artifact_count": sum(artifact_counts.values()),
        "outstanding_reproducible_crashes": sum(artifact_counts.values()),
        "timeout_behavior_clean": artifact_counts["timeout"] == 0,
        "oom_behavior_clean": artifact_counts["oom"] == 0,
        "timeout_seconds": timeout_seconds,
        "rss_limit_mb": rss_limit_mb,
        "malloc_limit_mb": malloc_limit_mb,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", action="append", type=parse_target, required=True)
    parser.add_argument("--corpus-root", type=pathlib.Path, required=True)
    parser.add_argument("--artifact-root", type=pathlib.Path, required=True)
    parser.add_argument("--hours", type=float, default=24.0)
    parser.add_argument("--jobs", type=int, default=max(1, os.cpu_count() or 1))
    parser.add_argument("--timeout", type=int, default=5)
    parser.add_argument("--rss-limit-mb", type=int, default=2048)
    parser.add_argument("--malloc-limit-mb", type=int, default=1024)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--source-commits", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    if args.hours <= 0 or args.jobs <= 0 or args.timeout <= 0 or args.rss_limit_mb <= 0 or args.malloc_limit_mb <= 0:
        parser.error("hours, jobs, timeout and allocation limits must be positive")
    try:
        commits = load_source_commits(args.source_commits)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    records: dict[str, dict[str, object]] = {}
    for name, executable in args.target:
        if not executable.is_file():
            parser.error(f"fuzzer does not exist: {executable}")
        if name in records:
            parser.error(f"duplicate target name: {name}")
        records[name] = run_target(
            name, executable, args.corpus_root, args.artifact_root,
            args.hours * 3600.0, args.jobs, args.timeout,
            args.rss_limit_mb, args.malloc_limit_mb,
        )
    report = {
        "schema": 2,
        "generator": "xair-run-fuzz-qualification/2",
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "host": {"platform": platform.platform(), "machine": platform.machine(), "python": platform.python_version()},
        "run_id": args.run_id, "source_commits": commits,
        "targets": records,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    passed = all(
        record["aggregate_cpu_hours"] >= args.hours
        and record["sanitizers"] == ["address", "undefined"]
        and record["all_processes_exited_zero"] is True
        and record["outstanding_reproducible_crashes"] == 0
        and record["timeout_behavior_clean"] is True
        and record["oom_behavior_clean"] is True
        for record in records.values()
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
