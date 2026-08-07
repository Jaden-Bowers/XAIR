#!/usr/bin/env python3
"""Validate the semantic contract and emit deterministic readiness coverage."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

OP_RE = re.compile(r"\b(XAIR_OP_[A-Z0-9_]+)\b")
TERM_RE = re.compile(r"\b(XAIR_TERM_VIEW_[A-Z0-9_]+)\b")
MNEMONIC_RE = re.compile(r"^\s*ZYDIS_MNEMONIC_([A-Z0-9_]+),\s*$")
PINNED_MNEMONIC_COUNT = 1885
PINNED_MNEMONIC_SHA256 = "0f8fef2cbc9b66e857cd80bab5bd21a8021332200921bebe316ec68f7989af68"


def enum_members(header_text: str, pattern: re.Pattern[str]) -> set[str]:
    return set(pattern.findall(header_text))


def fail(message: str) -> None:
    raise ValueError(message)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--xair-header", type=Path, required=True)
    parser.add_argument("--semantics", type=Path, required=True)
    parser.add_argument("--matrix", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--zydis-header", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()

    header = args.xair_header.read_text(encoding="utf-8")
    semantics = args.semantics.read_text(encoding="utf-8")
    version = re.search(r"Contract version:\s*\*\*([0-9]+\.[0-9]+\.[0-9]+)\*\*", semantics)
    if not version:
        fail("semantic contract has no parseable version")

    opcodes = enum_members(header, OP_RE)
    terms = enum_members(header, TERM_RE)
    missing_ops = sorted(opcodes - enum_members(semantics, OP_RE))
    missing_terms = sorted(terms - enum_members(semantics, TERM_RE))
    if missing_ops:
        fail("undocumented opcodes: " + ", ".join(missing_ops))
    if missing_terms:
        fail("undocumented terminators: " + ", ".join(missing_terms))

    with args.matrix.open(encoding="utf-8", newline="") as matrix_file:
        rows = list(csv.DictReader(matrix_file))
    expected_fields = {"mnemonic", "tier", "disposition", "current_status", "semantic_tests", "notes"}
    if not rows or set(rows[0]) != expected_fields:
        fail("instruction matrix columns do not match the contract schema")

    names = [row["mnemonic"] for row in rows]
    duplicates = sorted(name for name, count in Counter(names).items() if count != 1)
    if duplicates:
        fail("duplicate mnemonic rows: " + ", ".join(duplicates))
    if names != sorted(names):
        fail("instruction matrix must be sorted by mnemonic")
    if len(names) != PINNED_MNEMONIC_COUNT:
        fail(f"pinned Zydis 5.0.0 matrix must contain {PINNED_MNEMONIC_COUNT} mnemonics")
    mnemonic_hash = hashlib.sha256(("\n".join(names) + "\n").encode("ascii")).hexdigest()
    if mnemonic_hash != PINNED_MNEMONIC_SHA256:
        fail("matrix mnemonic set/order does not match the pinned Zydis 5.0.0 enum")

    allowed_dispositions = {"exact", "opaque", "unsupported"}
    allowed_current = {"exact", "partial", "opaque", "unsupported"}
    for row in rows:
        if row["tier"] not in {"0", "1", "2", "3"}:
            fail(f"{row['mnemonic']}: invalid tier {row['tier']!r}")
        if row["disposition"] not in allowed_dispositions:
            fail(f"{row['mnemonic']}: invalid disposition {row['disposition']!r}")
        if row["current_status"] not in allowed_current:
            fail(f"{row['mnemonic']}: invalid current status {row['current_status']!r}")
        if row["tier"] in {"0", "1"} and row["disposition"] != "exact":
            fail(f"{row['mnemonic']}: Tier {row['tier']} must target exact semantics")
        if row["tier"] in {"0", "1"} and row["current_status"] != "exact":
            fail(f"{row['mnemonic']}: Phase 3 requires completed exact Tier {row['tier']} semantics")
        if row["current_status"] != "unsupported" and not row["semantic_tests"]:
            fail(f"{row['mnemonic']}: implemented semantics require test references")
        for reference in filter(None, row["semantic_tests"].split(";")):
            path_text, separator, test_name = reference.partition("::")
            test_path = args.source_root / path_text
            if not separator or not test_name or not test_path.is_file():
                fail(f"{row['mnemonic']}: invalid semantic test reference {reference!r}")
            if test_name not in test_path.read_text(encoding="utf-8"):
                fail(f"{row['mnemonic']}: missing semantic test {reference!r}")

    if args.zydis_header:
        zydis_names = [match.group(1) for line in args.zydis_header.read_text(encoding="utf-8").splitlines()
                       if (match := MNEMONIC_RE.match(line)) and match.group(1) != "INVALID"]
        if set(names) != set(zydis_names):
            fail("matrix and pinned Zydis mnemonic enum differ: missing=" +
                 repr(sorted(set(zydis_names) - set(names))) + " extra=" +
                 repr(sorted(set(names) - set(zydis_names))))

    by_tier = Counter(row["tier"] for row in rows)
    by_disposition = Counter(row["disposition"] for row in rows)
    by_current = Counter(row["current_status"] for row in rows)
    implemented = sum(count for status, count in by_current.items() if status != "unsupported")
    report = {
        "schema": "xair-semantic-coverage-v1",
        "contract_version": version.group(1),
        "zydis_version": "5.0.0",
        "mnemonics": len(rows),
        "implemented_mnemonics": implemented,
        "implemented_percent": round(100.0 * implemented / len(rows), 4),
        "by_tier": {key: by_tier[key] for key in sorted(by_tier)},
        "by_disposition": {key: by_disposition[key] for key in sorted(by_disposition)},
        "by_current_status": {key: by_current[key] for key in sorted(by_current)},
        "documented_opcodes": len(opcodes),
        "documented_terminators": len(terms),
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
