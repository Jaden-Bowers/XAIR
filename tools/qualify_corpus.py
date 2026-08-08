#!/usr/bin/env python3
"""Analyze a content-unique, category-attested private PE64 corpus."""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import hashlib
import json
import os
import pathlib
import platform
import subprocess
import time

from qualification_common import load_source_commits


SUFFIXES = {".exe", ".dll", ".sys", ".cpl", ".ocx"}
REQUIRED_CATEGORIES = {
    "msvc-debug", "msvc-release", "clang-cl", "mingw", "c", "cpp",
    "o0", "o1", "o2", "ox", "exceptions-rtti", "switch-heavy",
    "static-crt", "dynamic-crt", "drivers", "dlls", "packed", "obfuscated",
}
OPTIONAL_CATEGORIES = {"malware"}


def parse_source(text: str) -> tuple[tuple[str, ...], pathlib.Path]:
    labels, separator, root = text.partition("=")
    categories = tuple(sorted(set(labels.split(","))))
    if not separator or not root or not categories or any(not item for item in categories):
        raise argparse.ArgumentTypeError("source must be CATEGORY[,CATEGORY...]=PATH")
    unknown = set(categories) - REQUIRED_CATEGORIES - OPTIONAL_CATEGORIES
    if unknown:
        raise argparse.ArgumentTypeError("unknown corpus categories: " + ", ".join(sorted(unknown)))
    return categories, pathlib.Path(root)


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def is_pe64(path: pathlib.Path) -> bool:
    try:
        with path.open("rb") as stream:
            header = stream.read(64)
            if len(header) != 64 or header[:2] != b"MZ":
                return False
            pe_offset = int.from_bytes(header[60:64], "little")
            if pe_offset > 64 * 1024 * 1024:
                return False
            stream.seek(pe_offset)
            pe = stream.read(26)
            return (
                len(pe) == 26 and pe[:4] == b"PE\0\0"
                and int.from_bytes(pe[4:6], "little") == 0x8664
                and int.from_bytes(pe[24:26], "little") == 0x20B
            )
    except OSError:
        return False


def candidates(root: pathlib.Path) -> list[pathlib.Path]:
    if root.is_file():
        values = [root] if root.suffix.lower() in SUFFIXES else []
    elif root.is_dir():
        values = [path for path in root.rglob("*") if path.is_file() and path.suffix.lower() in SUFFIXES]
    else:
        values = []
    return sorted((path.resolve() for path in values if is_pe64(path)), key=lambda value: str(value).lower())


def failed_record(content_hash: str, categories: tuple[str, ...], size: int, reason: str, elapsed: float) -> dict[str, object]:
    crashed = False
    if reason.startswith("exit-"):
        try:
            exit_code = int(reason.removeprefix("exit-"))
            crashed = exit_code < 0 or (exit_code & 0xC0000000) == 0xC0000000
        except ValueError:
            pass
    return {
        "sha256": content_hash,
        "categories": list(categories),
        "size": size,
        "failed": True,
        "crashed": crashed,
        "failure_reason": reason,
        "elapsed_seconds": elapsed,
    }


def nonnegative_int(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{name} is not an integer")
    if value < 0:
        raise ValueError(f"{name} is negative")
    return value


def run_one(tool: pathlib.Path, categories: tuple[str, ...], path: pathlib.Path, content_hash: str, timeout: float) -> dict[str, object]:
    command = [str(tool), "analyze", "--json", "--balanced", str(path)]
    started = time.perf_counter()
    try:
        first = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return failed_record(content_hash, categories, path.stat().st_size, "timeout-first", time.perf_counter() - started)
    except OSError:
        return failed_record(content_hash, categories, path.stat().st_size, "launch-failed", time.perf_counter() - started)
    if first.returncode != 0:
        return failed_record(content_hash, categories, path.stat().st_size, f"exit-{first.returncode}", time.perf_counter() - started)
    try:
        record = json.loads(first.stdout)
        if not isinstance(record, dict) or record.get("status") != "ok":
            raise ValueError("analysis output is not a successful object")
        second = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        if second.returncode != 0:
            return failed_record(content_hash, categories, path.stat().st_size, f"exit-{second.returncode}", time.perf_counter() - started)
        second_record = json.loads(second.stdout)
        if not isinstance(second_record, dict):
            raise ValueError("second analysis output is not an object")
        stats = record.get("stats")
        semantic = record.get("semantic_coverage")
        families = record.get("opaque_families")
        if not isinstance(stats, dict) or not isinstance(semantic, dict) or not isinstance(families, dict):
            raise ValueError("analysis output lacks required metrics")
        decode_attempts = nonnegative_int(stats.get("instructions_decoded"), "decode attempts")
        exact = nonnegative_int(semantic.get("exact_instructions"), "exact")
        opaque = nonnegative_int(semantic.get("opaque_instructions"), "opaque")
        failed = nonnegative_int(semantic.get("failed_instructions"), "failed")
        instructions = exact + opaque + failed
        normalized_families = {str(name): nonnegative_int(count, "opaque family count") for name, count in families.items()}
        if opaque != 0 and not normalized_families:
            raise ValueError("opaque instructions lack a family ranking")
        packed = record.get("packed_or_obfuscated") is True
        incomplete = record.get("analysis_incomplete") is True
        if packed and not incomplete:
            raise ValueError("packed sample was reported complete")
    except subprocess.TimeoutExpired:
        return failed_record(content_hash, categories, path.stat().st_size, "timeout-second", time.perf_counter() - started)
    except (json.JSONDecodeError, TypeError, ValueError, OSError) as exc:
        return failed_record(content_hash, categories, path.stat().st_size, f"invalid-output:{exc}", time.perf_counter() - started)

    return {
        "sha256": content_hash,
        "categories": list(categories),
        "size": path.stat().st_size,
        "arch": record.get("arch"),
        "fingerprint": record.get("fingerprint"),
        "functions": nonnegative_int(record.get("functions", 0), "functions"),
        "blocks": nonnegative_int(record.get("nodes", 0), "blocks"),
        "calls": nonnegative_int(stats.get("call_sites", 0), "calls"),
        "indirect_targets": nonnegative_int(record.get("indirect_candidates", 0), "indirect targets"),
        "instructions": instructions,
        "decode_attempts": decode_attempts,
        "exact": exact,
        "opaque": opaque,
        "opaque_families": normalized_families,
        "failed_instructions": failed,
        "peak_memory_bytes": nonnegative_int(stats.get("peak_memory_bytes", 0), "peak memory"),
        "packed": packed,
        "incomplete": incomplete,
        "deterministic": first.stdout == second.stdout,
        "failed": False,
        "crashed": False,
        "elapsed_seconds": time.perf_counter() - started,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", type=pathlib.Path, required=True)
    parser.add_argument("--source", type=parse_source, action="append")
    parser.add_argument("--source-manifest", type=pathlib.Path)
    parser.add_argument("--limit", type=int, default=500)
    parser.add_argument("--jobs", type=int, default=max(1, min(8, os.cpu_count() or 1)))
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--source-commits", type=pathlib.Path, required=True)
    args = parser.parse_args()
    tool = args.tool.resolve()
    if args.limit < 500 or args.jobs <= 0 or args.timeout <= 0:
        parser.error("release qualification requires limit>=500, jobs>0 and timeout>0")
    if not tool.is_file():
        parser.error(f"analysis tool does not exist: {tool}")
    try:
        commits = load_source_commits(args.source_commits)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))

    sources = list(args.source or [])
    if args.source_manifest:
        try:
            source_document = json.loads(args.source_manifest.read_text(encoding="utf-8"))
            if source_document.get("schema") != 1 or not isinstance(source_document.get("sources"), list):
                raise ValueError("source manifest schema is invalid")
            for record in source_document["sources"]:
                labels = tuple(sorted(set(record["categories"])))
                unknown = set(labels) - REQUIRED_CATEGORIES - OPTIONAL_CATEGORIES
                if not labels or unknown or not isinstance(record.get("root"), str):
                    raise ValueError("source manifest contains an invalid source")
                sources.append((labels, pathlib.Path(record["root"])))
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            parser.error(str(exc))
    if not sources:
        parser.error("at least one --source or --source-manifest is required")
    pools = [(labels, candidates(root)) for labels, root in sources]
    selected: list[tuple[tuple[str, ...], pathlib.Path, str]] = []
    seen_hashes: set[str] = set()
    positions = [0] * len(pools)
    while len(selected) < args.limit:
        added = False
        for pool_index, (labels, source_pool) in enumerate(pools):
            while positions[pool_index] < len(source_pool):
                path = source_pool[positions[pool_index]]
                positions[pool_index] += 1
                content_hash = sha256_file(path)
                if content_hash in seen_hashes:
                    continue
                selected.append((labels, path, content_hash))
                seen_hashes.add(content_hash)
                added = True
                break
            if len(selected) == args.limit:
                break
        if not added:
            break
    if len(selected) < args.limit:
        parser.error(f"only {len(selected)} content-unique PE64 binaries were found")

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        records = list(pool.map(lambda item: run_one(tool, item[0], item[1], item[2], args.timeout), selected))
    records.sort(key=lambda item: str(item["sha256"]))
    usable = [item for item in records if not item.get("failed") and item.get("arch") == "x86_64"]
    nonpacked = [item for item in usable if not item.get("packed")]
    exact = sum(int(item["exact"]) for item in nonpacked)
    instructions = sum(int(item["instructions"]) for item in nonpacked)
    category_counts = {
        category: sum(category in item.get("categories", []) for item in usable)
        for category in sorted(REQUIRED_CATEGORIES | OPTIONAL_CATEGORIES)
    }
    opaque_totals: dict[str, int] = {}
    for item in usable:
        for family, count in dict(item.get("opaque_families", {})).items():
            opaque_totals[str(family)] = opaque_totals.get(str(family), 0) + int(count)
    report = {
        "schema": 2,
        "generator": "xair-qualify-corpus/2",
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "host": {"platform": platform.platform(), "machine": platform.machine(), "python": platform.python_version()},
        "tool_sha256": sha256_file(tool),
        "source_commits": commits,
        "source_manifest_sha256": sha256_file(args.source_manifest) if args.source_manifest else None,
        "pe64_samples": len(usable),
        "analyzed_samples": len(records),
        "unique_content_hashes": len({str(item["sha256"]) for item in records}),
        "crashes": sum(bool(item.get("crashed")) for item in records),
        "failures": sum(bool(item.get("failed")) for item in records),
        "nonpacked_exact_lift_rate": (exact / instructions) if instructions else 0.0,
        "deterministic": all(bool(item.get("deterministic")) for item in usable),
        "private_paths_recorded": False,
        "packed_samples_incomplete": all(not item.get("packed") or item.get("incomplete") for item in usable),
        "attested_adversarial_incomplete": all(
            not ({"packed", "obfuscated"} & set(item.get("categories", []))) or item.get("incomplete")
            for item in usable
        ),
        "accounting_consistent": all(int(item["exact"]) + int(item["opaque"]) + int(item["failed_instructions"]) == int(item["instructions"]) for item in usable),
        "total_elapsed_seconds": sum(float(item.get("elapsed_seconds", 0.0)) for item in records),
        "category_counts": category_counts,
        "opaque_families_ranked": all(int(item.get("opaque", 0)) == 0 or bool(item.get("opaque_families")) for item in usable),
        "opaque_family_ranking": [
            {"family": family, "count": count}
            for family, count in sorted(opaque_totals.items(), key=lambda item: (-item[1], item[0]))
        ],
        "samples": records,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({key: value for key, value in report.items() if key != "samples"}, indent=2, sort_keys=True))
    passed = (
        len(usable) == args.limit == len(records)
        and report["unique_content_hashes"] == args.limit
        and report["crashes"] == 0 and report["failures"] == 0
        and report["deterministic"] and report["packed_samples_incomplete"]
        and report["attested_adversarial_incomplete"]
        and report["accounting_consistent"] and report["opaque_families_ranked"]
        and report["nonpacked_exact_lift_rate"] >= 0.97
        and all(category_counts[category] > 0 for category in REQUIRED_CATEGORIES)
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
