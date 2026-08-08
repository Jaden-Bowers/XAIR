#!/usr/bin/env python3
"""Validate component and pinned dependency license material."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import sys
import tomllib


EXPECTED = {
    "kb/zydis/LICENSE": "77f4584207ed4f10ca1455dfdd25264687321221692f37761e3c7d62100e3d9e",
    "kb/zydis/dependencies/zycore/LICENSE": "7991ec4481a82c51d196f7440fda34c578aab51f8b9c7023935c6e03b57638bd",
    "vendor/z3/LICENSE.txt": "26a0a08e51bfccaa3850e4418426a710ee3fa98e93f35637c4f06e8de041a470",
}


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ir-root", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path)
    args = parser.parse_args()
    root = args.ir_root.resolve()
    errors: list[str] = []
    for component in ("xair", "xair_cfg", "xair_sym"):
        license_path = root / component / "LICENSE"
        license_text = " ".join(license_path.read_text(encoding="utf-8").split()) if license_path.is_file() else ""
        if not all(clause in license_text for clause in (
            "Proprietary License", "Copyright (c) 2026 Jaden Bowers. All rights reserved.",
            "No permission is granted", 'THE SOFTWARE IS PROVIDED "AS IS"',
            "IN NO EVENT SHALL THE COPYRIGHT HOLDER BE LIABLE",
        )):
            errors.append(f"missing or unexpected component license: {component}")
        reuse_path = root / component / "REUSE.toml"
        license_ref = root / component / "LICENSES" / "LicenseRef-XAIR-Proprietary.txt"
        try:
            reuse = tomllib.loads(reuse_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            reuse = {}
        annotations = reuse.get("annotations", []) if isinstance(reuse, dict) else []
        if reuse.get("version") != 1 or not isinstance(annotations, list) or not any(
            item.get("SPDX-License-Identifier") == "LicenseRef-XAIR-Proprietary"
            and item.get("SPDX-FileCopyrightText") == "2026 Jaden Bowers"
            for item in annotations if isinstance(item, dict)
        ):
            errors.append(f"missing SPDX/REUSE annotations: {component}")
        license_ref_text = " ".join(license_ref.read_text(encoding="utf-8").split()) if license_ref.is_file() else ""
        if not all(clause in license_ref_text for clause in (
            "Copyright (c) 2026 Jaden Bowers. All rights reserved.",
            "No permission is granted", 'THE SOFTWARE IS PROVIDED "AS IS"',
        )):
            errors.append(f"missing SPDX license reference text: {component}")
    notice = root / "xair" / "THIRD_PARTY_NOTICES.md"
    if not notice.is_file():
        errors.append("missing THIRD_PARTY_NOTICES.md")
    else:
        notice_text = notice.read_text(encoding="utf-8")
        for required in ("Zydis", "Zycore", "Z3 Theorem Prover", "License: MIT", "https://github.com/zyantific/zydis", "https://github.com/Z3Prover/z3"):
            if required not in notice_text:
                errors.append(f"third-party notice lacks: {required}")
        if "Ã" in notice_text:
            errors.append("third-party notice contains broken UTF-8 text")
    for relative, expected in EXPECTED.items():
        path = root / pathlib.PurePosixPath(relative)
        if not path.is_file():
            errors.append(f"missing dependency license: {relative}")
        elif digest(path) != expected:
            errors.append(f"dependency license changed and requires review: {relative}")
    report = {
        "schema": 2, "generator": "xair-audit-licenses/2",
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "license_audit_passed": not errors, "errors": errors,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
