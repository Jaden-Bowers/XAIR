#!/usr/bin/env python3
"""Generate stop-ship assertions as JSON-pointer references to measured evidence."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib

from qualification_common import load_source_commits


BUILD_ASSERTIONS = (
    "unsupported_instructions_explicit", "unknown_branches_fork", "calls_first_class",
    "win64_abi_correct", "provenance_complete", "concrete_z3_agree",
    "sparse_symbolic_memory", "call_models_invoked", "limits_report_incomplete",
    "parallel_work_not_duplicated", "cfg_recovery_provenance", "pe_import_identity",
    "serialization_deterministic",
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--source-commits", type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        commits = load_source_commits(args.source_commits)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    assertions = {
        key: [{"file": "builds.json", "pointer": f"/contract_tests/{key}", "equals": True}]
        for key in BUILD_ASSERTIONS
    }
    assertions["static_dependencies"] = [
        {"file": "release.json", "pointer": "/platforms/windows/static_dependencies", "equals": True},
        {"file": "release.json", "pointer": "/platforms/linux/static_dependencies", "equals": True},
        {"file": "release.json", "pointer": "/platforms/windows/static_msvc_runtime", "equals": True},
    ]
    assertions["opaque_evidence_labeled"] = [
        {"file": "corpus.json", "pointer": "/packed_samples_incomplete", "equals": True},
        {"file": "corpus.json", "pointer": "/accounting_consistent", "equals": True},
    ]
    document = {
        "schema": 2, "generator": "xair-generate-stop-ship-evidence/2",
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "source_commits": commits, "assertions": assertions,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
