#!/usr/bin/env python3
"""Bind qualification evidence to clean source revisions and exact file hashes."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import platform
import subprocess


EVIDENCE_FILES = (
    "builds.json", "fuzz.json", "corpus.json", "coverage.json",
    "performance.json", "release.json", "stop-ship.json",
)


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(repo: pathlib.Path, *arguments: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *arguments], check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ).stdout.strip()


def clean_commit(repo: pathlib.Path) -> str:
    commit = git(repo, "rev-parse", "HEAD")
    if len(commit) != 40 or any(ch not in "0123456789abcdef" for ch in commit.lower()):
        raise ValueError(f"{repo} did not resolve to a full commit")
    if git(repo, "status", "--porcelain", "--untracked-files=normal"):
        raise ValueError(f"qualification source tree is dirty: {repo}")
    return commit.lower()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", type=pathlib.Path, required=True)
    parser.add_argument("--xair-root", type=pathlib.Path, required=True)
    parser.add_argument("--cfg-root", type=pathlib.Path, required=True)
    parser.add_argument("--sym-root", type=pathlib.Path, required=True)
    parser.add_argument("--build-options", type=pathlib.Path, required=True)
    parser.add_argument("--generated-at")
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        build_options = json.loads(args.build_options.read_text(encoding="utf-8"))
        if not isinstance(build_options, dict) or not build_options:
            raise ValueError("build-options must be a nonempty JSON object")
        source_commits = {
            "xair": clean_commit(args.xair_root.resolve()),
            "xair_cfg": clean_commit(args.cfg_root.resolve()),
            "xair_sym": clean_commit(args.sym_root.resolve()),
        }
        generated_at = args.generated_at or dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        dt.datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
        host = {
            "node": platform.node(), "platform": platform.platform(),
            "machine": platform.machine(), "processor": platform.processor(),
            "python": platform.python_version(),
        }
        files: dict[str, object] = {}
        for name in EVIDENCE_FILES:
            path = args.results / name
            document = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(document, dict):
                raise ValueError(f"{name} is not a JSON object")
            files[name] = {
                "sha256": sha256(path), "bytes": path.stat().st_size,
                "schema": document.get("schema"), "generator": document.get("generator"),
            }
    except (OSError, ValueError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    host_fingerprint = hashlib.sha256(json.dumps(host, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    option_bytes = json.dumps(build_options, sort_keys=True, separators=(",", ":")).encode("utf-8")
    identity_input = json.dumps({"source_commits": source_commits, "build_options": build_options, "files": files}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    manifest = {
        "schema": 2, "generator": "xair-generate-qualification-manifest/2",
        "generated_at": generated_at, "qualification_id": hashlib.sha256(identity_input).hexdigest(),
        "source_commits": source_commits, "host": host,
        "host_fingerprint": host_fingerprint,
        "build_options": build_options,
        "build_options_sha256": hashlib.sha256(option_bytes).hexdigest(),
        "files": files,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
