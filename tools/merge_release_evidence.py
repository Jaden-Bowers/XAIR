#!/usr/bin/env python3
"""Merge strict Windows and Linux release audit records."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=pathlib.Path, action="append", required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    platforms: dict[str, dict] = {}
    source_commits: dict[str, str] | None = None
    for path in args.input:
        document = json.loads(path.read_text(encoding="utf-8"))
        if document.get("schema") != 2 or document.get("generator") != "xair-audit-release-artifact/2":
            parser.error(f"invalid release audit: {path}")
        platform_name = document.get("platform")
        if platform_name not in {"windows", "linux"} or platform_name in platforms:
            parser.error(f"duplicate or invalid release platform: {platform_name}")
        if source_commits is None:
            source_commits = document.get("source_commits")
        elif source_commits != document.get("source_commits"):
            parser.error("release audits refer to different source commits")
        platforms[platform_name] = document
    if set(platforms) != {"windows", "linux"}:
        parser.error("Windows and Linux release audits are both required")
    document = {
        "schema": 2, "generator": "xair-merge-release-evidence/2",
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "platforms": platforms, "source_commits": source_commits,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
