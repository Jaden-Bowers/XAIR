"""Shared strict helpers for qualification evidence producers."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess


def git_commit(repo: pathlib.Path) -> str:
    value = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True,
        capture_output=True, text=True,
    ).stdout.strip().lower()
    if re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise ValueError(f"invalid Git commit for {repo}")
    return value


def source_commits(xair: pathlib.Path, cfg: pathlib.Path, sym: pathlib.Path) -> dict[str, str]:
    return {"xair": git_commit(xair), "xair_cfg": git_commit(cfg), "xair_sym": git_commit(sym)}


def load_source_commits(path: pathlib.Path) -> dict[str, str]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or set(value) != {"xair", "xair_cfg", "xair_sym"}:
        raise ValueError("source commit manifest must contain xair, xair_cfg and xair_sym")
    if not all(isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit) for commit in value.values()):
        raise ValueError("source commit manifest contains an invalid commit")
    return value
