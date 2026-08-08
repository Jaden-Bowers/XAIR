#!/usr/bin/env python3
"""Enforce line and branch coverage independently per critical subsystem."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib

from qualification_common import load_source_commits


CRITICAL_SUBSYSTEMS = {
    "ir-core": (
        "xair/src/xair.c", "xair/src/xair_binary.c", "xair/src/xair_frontend.c",
        "xair/src/xair_platform.c", "xair/src/xair_vex.c",
        "xair/src/xair_x86_decode.c", "xair/src/xair_x86_decode_zydis.c",
    ),
    "cfg": (
        "xair_cfg/src/xair_cfg.c", "xair_cfg/src/xair_cfg_analysis.c",
        "xair_cfg/src/xair_cfg_builder.c",
        "xair_cfg/src/xair_cfg_cache.c", "xair_cfg/src/xair_cfg_calls.c",
        "xair_cfg/src/xair_cfg_decode.c", "xair_cfg/src/xair_cfg_decode_zydis.c",
        "xair_cfg/src/xair_cfg_decode_zydis_mini.c", "xair_cfg/src/xair_cfg_decoder.c",
        "xair_cfg/src/xair_cfg_functions.c", "xair_cfg/src/xair_cfg_indirect.c",
        "xair_cfg/src/xair_cfg_imports.c", "xair_cfg/src/xair_cfg_ir.c",
        "xair_cfg/src/xair_cfg_roots.c", "xair_cfg/src/xair_cfg_verify.c",
    ),
    "symbolic": (
        "xair_sym/src/xair_sym_capabilities.c", "xair_sym/src/xair_sym_concolic.c",
        "xair_sym/src/xair_sym_core.c", "xair_sym/src/xair_sym_environment.c",
        "xair_sym/src/xair_sym_exec.c",
        "xair_sym/src/xair_sym_memory.c", "xair_sym/src/xair_sym_parallel.c",
        "xair_sym/src/xair_sym_program.c", "xair_sym/src/xair_sym_snapshot.c",
        "xair_sym/src/xair_sym_solver_z3.c", "xair_sym/src/xair_sym_taint.c",
    ),
}


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--gcovr-json", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--source-commits", type=pathlib.Path, required=True)
    parser.add_argument("--line-min", type=float, default=85.0)
    parser.add_argument("--branch-min", type=float, default=70.0)
    args = parser.parse_args()
    source = json.loads(args.gcovr_json.read_text(encoding="utf-8"))
    try:
        commits = load_source_commits(args.source_commits)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    if not isinstance(source, dict) or not isinstance(source.get("files"), list):
        parser.error("gcovr JSON lacks a files array")
    records = {
        str(record.get("file", "")).replace("\\", "/"): record
        for record in source["files"] if isinstance(record, dict)
    }
    subsystem_reports: dict[str, dict[str, object]] = {}
    all_passed = True
    for subsystem, suffixes in CRITICAL_SUBSYSTEMS.items():
        counts = {"line_covered": 0, "line_total": 0, "branch_covered": 0, "branch_total": 0}
        matched: list[str] = []
        missing: list[str] = []
        for suffix in suffixes:
            names = [name for name in records if name.endswith(suffix)]
            if len(names) != 1:
                missing.append(suffix)
                continue
            name = names[0]
            matched.append(name)
            for line in records[name].get("lines", []):
                if not isinstance(line, dict):
                    continue
                if "count" in line:
                    counts["line_total"] += 1
                    if int(line.get("count", 0)) > 0:
                        counts["line_covered"] += 1
                for branch in line.get("branches", []):
                    counts["branch_total"] += 1
                    if int(branch.get("count", 0)) > 0:
                        counts["branch_covered"] += 1
        line_percent = 100.0 * counts["line_covered"] / counts["line_total"] if counts["line_total"] else 0.0
        branch_percent = 100.0 * counts["branch_covered"] / counts["branch_total"] if counts["branch_total"] else 0.0
        passed = not missing and line_percent >= args.line_min and branch_percent >= args.branch_min
        all_passed = all_passed and passed
        subsystem_reports[subsystem] = {
            **counts, "line_percent": line_percent, "branch_percent": branch_percent,
            "required_files": list(suffixes), "files": sorted(matched),
            "missing_files": missing, "passed": passed,
        }
    total_line_covered = sum(int(item["line_covered"]) for item in subsystem_reports.values())
    total_line_count = sum(int(item["line_total"]) for item in subsystem_reports.values())
    total_branch_covered = sum(int(item["branch_covered"]) for item in subsystem_reports.values())
    total_branch_count = sum(int(item["branch_total"]) for item in subsystem_reports.values())
    report = {
        "schema": 2, "generator": "xair-check-coverage/2",
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "gcovr_json_sha256": sha256(args.gcovr_json),
        "source_commits": commits,
        "line_threshold": args.line_min, "branch_threshold": args.branch_min,
        "critical_line_percent": 100.0 * total_line_covered / total_line_count if total_line_count else 0.0,
        "critical_branch_percent": 100.0 * total_branch_covered / total_branch_count if total_branch_count else 0.0,
        "line_covered": total_line_covered, "line_total": total_line_count,
        "branch_covered": total_branch_covered, "branch_total": total_branch_count,
        "subsystems": subsystem_reports, "all_subsystems_passed": all_passed,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
