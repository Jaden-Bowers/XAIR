#!/usr/bin/env python3
"""Verify pinned hashes and the Phase 3 PE64 semantic-coverage gate."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--measure", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    subprocess.run([sys.executable, str(args.manifest.parent / "generate_corpus.py"), "--check"], check=True)
    if not manifest.get("approved"):
        raise SystemExit("corpus is not approved")
    totals = {key: 0 for key in ("instructions", "exact", "opaque", "control", "control_exact")}
    fixtures = []
    for item in manifest["fixtures"]:
        path = args.manifest.parent / item["file"]
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != item["sha256"]:
            raise SystemExit(f"hash mismatch: {item['file']}")
        completed = subprocess.run([str(args.measure), str(path), str(item["code_size"])],
                                   check=True, text=True, capture_output=True)
        measured = json.loads(completed.stdout)
        fixtures.append(measured)
        for key in totals:
            totals[key] += measured[key]
    totals["exact_percent"] = round(100.0 * totals["exact"] / totals["instructions"], 4)
    report = {"schema": "xair-phase3-corpus-report-v1", "manifest": args.manifest.name,
              "fixtures": fixtures, "totals": totals,
              "gates": {"exact_percent_minimum": 97.0, "control_exact_required": True}}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if totals["exact_percent"] < 97.0:
        raise SystemExit(f"exact lift rate {totals['exact_percent']}% is below 97%")
    if totals["control"] != totals["control_exact"]:
        raise SystemExit("control-flow exactness is below 100%")
    print(json.dumps(totals, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
