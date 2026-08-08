#!/usr/bin/env python3
"""Generate stop-ship/manifest records and execute the final fail-closed gate."""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

from qualification_common import source_commits


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", type=pathlib.Path, required=True)
    parser.add_argument("--xair-root", type=pathlib.Path, required=True)
    parser.add_argument("--cfg-root", type=pathlib.Path, required=True)
    parser.add_argument("--sym-root", type=pathlib.Path, required=True)
    parser.add_argument("--build-options", type=pathlib.Path, required=True)
    parser.add_argument("--max-age-days", type=int, default=30)
    args = parser.parse_args()
    root = pathlib.Path(__file__).resolve().parent
    args.results.mkdir(parents=True, exist_ok=True)
    commits_path = args.results / ".source-commits.json"
    commits_path.write_text(json.dumps(source_commits(args.xair_root, args.cfg_root, args.sym_root), sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    commands = (
        [sys.executable, str(root / "generate_stop_ship_evidence.py"), "--results", str(args.results), "--source-commits", str(commits_path), "--output", str(args.results / "stop-ship.json")],
        [sys.executable, str(root / "generate_qualification_manifest.py"), "--results", str(args.results), "--xair-root", str(args.xair_root), "--cfg-root", str(args.cfg_root), "--sym-root", str(args.sym_root), "--build-options", str(args.build_options), "--output", str(args.results / "manifest.json")],
        [sys.executable, str(root / "check_release_readiness.py"), "--results", str(args.results), "--max-age-days", str(args.max_age_days)],
    )
    try:
        for command in commands:
            subprocess.run(command, check=True)
    finally:
        commits_path.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
