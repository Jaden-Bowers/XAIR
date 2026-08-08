#!/usr/bin/env python3
"""Merge compatible fuzz shards without dropping failure evidence."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib

ARTIFACT_KINDS = ("crash", "timeout", "oom", "leak", "other")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=pathlib.Path, action="append", required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    merged: dict[str, dict[str, object]] = {}
    run_ids: set[str] = set()
    errors: list[str] = []
    source_commits: dict[str, str] | None = None
    for path in args.input:
        document = json.loads(path.read_text(encoding="utf-8"))
        if document.get("schema") != 2 or document.get("generator") != "xair-run-fuzz-qualification/2":
            parser.error(f"unsupported fuzz evidence schema in {path}")
        run_id = document.get("run_id")
        if not isinstance(run_id, str) or not run_id or run_id in run_ids:
            parser.error(f"missing or duplicate run_id in {path}: {run_id!r}")
        run_ids.add(run_id)
        if source_commits is None:
            source_commits = document.get("source_commits")
        elif source_commits != document.get("source_commits"):
            errors.append(f"{path} uses different source commits")
        targets = document.get("targets")
        if not isinstance(targets, dict) or not targets:
            parser.error(f"missing targets in {path}")
        for name, record_value in targets.items():
            if not isinstance(record_value, dict):
                parser.error(f"invalid target record {name} in {path}")
            record = record_value
            artifact_counts = record.get("artifact_counts")
            if (
                not isinstance(artifact_counts, dict)
                or set(artifact_counts) != set(ARTIFACT_KINDS)
                or any(not isinstance(value, int) or isinstance(value, bool) or value < 0 for value in artifact_counts.values())
            ):
                parser.error(f"invalid artifact counts for {name} in {path}")
            artifact_total = sum(artifact_counts.values())
            if record.get("artifact_count") != artifact_total or record.get("outstanding_reproducible_crashes") != artifact_total:
                errors.append(f"{name} artifact totals are inconsistent in {path}")
            executable_hash = record.get("executable_sha256")
            if not isinstance(executable_hash, str) or len(executable_hash) != 64:
                parser.error(f"invalid executable hash for {name} in {path}")
            target = merged.setdefault(name, {
                "aggregate_cpu_hours": 0.0, "wall_hours": 0.0, "process_runs": 0,
                "sanitizers": [], "executable_sha256": executable_hash,
                "input_corpus_sha256": [], "output_corpus_sha256": [],
                "exit_codes": [], "all_processes_exited_zero": True,
                "artifact_counts": {kind: 0 for kind in ARTIFACT_KINDS},
                "artifact_count": 0, "outstanding_reproducible_crashes": 0,
                "timeout_behavior_clean": True, "oom_behavior_clean": True,
                "timeout_seconds": record.get("timeout_seconds"),
                "rss_limit_mb": record.get("rss_limit_mb"),
                "malloc_limit_mb": record.get("malloc_limit_mb"), "shards": 0,
            })
            if target["executable_sha256"] != executable_hash:
                errors.append(f"{name} shards used different executables")
            for option in ("timeout_seconds", "rss_limit_mb", "malloc_limit_mb"):
                if target[option] != record.get(option):
                    errors.append(f"{name} shards used different {option}")
            target["aggregate_cpu_hours"] = float(target["aggregate_cpu_hours"]) + float(record.get("aggregate_cpu_hours", 0.0))
            target["wall_hours"] = float(target["wall_hours"]) + float(record.get("wall_hours", 0.0))
            target["process_runs"] = int(target["process_runs"]) + int(record.get("process_runs", 0))
            target["sanitizers"] = sorted(set(target["sanitizers"]) | set(record.get("sanitizers", [])))
            target["input_corpus_sha256"].append(record.get("input_corpus_sha256"))
            target["output_corpus_sha256"].append(record.get("output_corpus_sha256"))
            shard_exit_codes = record.get("exit_codes", [])
            if not isinstance(shard_exit_codes, list):
                parser.error(f"invalid exit code list for {name} in {path}")
            target["exit_codes"].extend(shard_exit_codes)
            target["all_processes_exited_zero"] = (
                bool(target["all_processes_exited_zero"])
                and record.get("all_processes_exited_zero") is True
                and bool(shard_exit_codes) and all(code == 0 for code in shard_exit_codes)
            )
            for kind in target["artifact_counts"]:
                target["artifact_counts"][kind] += artifact_counts[kind]
            target["artifact_count"] = int(target["artifact_count"]) + artifact_total
            target["outstanding_reproducible_crashes"] = int(target["outstanding_reproducible_crashes"]) + artifact_total
            target["timeout_behavior_clean"] = bool(target["timeout_behavior_clean"]) and record.get("timeout_behavior_clean") is True and artifact_counts["timeout"] == 0
            target["oom_behavior_clean"] = bool(target["oom_behavior_clean"]) and record.get("oom_behavior_clean") is True and artifact_counts["oom"] == 0
            target["shards"] = int(target["shards"]) + 1
    for name, target in merged.items():
        if target["sanitizers"] != ["address", "undefined"]:
            errors.append(f"{name} does not have ASan and UBSan instrumentation")
        if target["all_processes_exited_zero"] is not True or target["outstanding_reproducible_crashes"] != 0:
            errors.append(f"{name} has a failed process or artifact")
        if target["timeout_behavior_clean"] is not True or target["oom_behavior_clean"] is not True:
            errors.append(f"{name} did not handle timeout/OOM cleanly")
    report = {
        "schema": 2, "generator": "xair-merge-fuzz-evidence/2",
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "run_ids": sorted(run_ids), "errors": errors, "source_commits": source_commits,
        "targets": dict(sorted(merged.items())),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
