#!/usr/bin/env python3
"""Generate a deterministic SPDX 2.3 SBOM from clean, present repositories."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import subprocess


def git(repo: pathlib.Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True).stdout.strip()


def repo_digest(repo: pathlib.Path, *, source_root: pathlib.Path | None = None) -> tuple[str, str]:
    expected = source_root or repo
    if not (expected / ".git").exists() or pathlib.Path(git(repo, "rev-parse", "--show-toplevel")).resolve() != expected.resolve():
        raise ValueError(f"source repository is missing Git provenance: {repo}")
    if git(repo, "status", "--porcelain", "--untracked-files=normal"):
        raise ValueError(f"source repository is dirty: {repo}")
    commit = git(repo, "rev-parse", "HEAD").lower()
    if len(commit) != 40:
        raise ValueError(f"source repository has no full commit: {repo}")
    digest = hashlib.sha256()
    records = git(repo, "ls-files", "-s", "-z").split("\0")
    if not any(records):
        raise ValueError(f"source repository has no tracked files: {repo}")
    for record in sorted(item for item in records if item):
        encoded = record.replace("\\", "/").encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return digest.hexdigest(), commit


def package(spdx_id: str, name: str, version: str, download: str, license_id: str, checksum: str, commit: str) -> dict[str, object]:
    return {
        "SPDXID": spdx_id, "name": name, "versionInfo": version,
        "downloadLocation": download, "filesAnalyzed": False,
        "licenseConcluded": license_id, "licenseDeclared": license_id,
        "copyrightText": "NOASSERTION",
        "checksums": [{"algorithm": "SHA256", "checksumValue": checksum}],
        "externalRefs": [{"referenceCategory": "OTHER", "referenceType": "xair-vcs-commit", "referenceLocator": commit}],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, required=True)
    parser.add_argument("--zydis-root", type=pathlib.Path, required=True)
    parser.add_argument("--z3-root", type=pathlib.Path, required=True)
    parser.add_argument("--zydis-version", required=True)
    parser.add_argument("--zycore-version", required=True)
    parser.add_argument("--z3-version", required=True)
    parser.add_argument("--xair-version", required=True)
    parser.add_argument("--cfg-version", required=True)
    parser.add_argument("--sym-version", required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--created", help="SPDX timestamp; defaults to SOURCE_DATE_EPOCH or current UTC")
    args = parser.parse_args()
    root = args.root.resolve()
    definitions = (
        ("SPDXRef-XAIR", "xair", root, args.xair_version, "NOASSERTION", "LicenseRef-XAIR-Proprietary"),
        ("SPDXRef-XAIR-CFG", "xair_cfg", root / "cfg", args.cfg_version, "NOASSERTION", "LicenseRef-XAIR-Proprietary"),
        ("SPDXRef-XAIR-SYM", "xair_sym", root / "sym", args.sym_version, "NOASSERTION", "LicenseRef-XAIR-Proprietary"),
        ("SPDXRef-Zydis", "Zydis", args.zydis_root.resolve(), args.zydis_version, "https://github.com/zyantific/zydis", "MIT"),
        ("SPDXRef-Zycore", "Zycore", (args.zydis_root / "dependencies" / "zycore").resolve(), args.zycore_version, "https://github.com/zyantific/zycore", "MIT"),
        ("SPDXRef-Z3", "Z3", args.z3_root.resolve(), args.z3_version, "https://github.com/Z3Prover/z3", "MIT"),
    )
    packages: list[dict[str, object]] = []
    try:
        for spdx_id, name, repo, version, upstream, license_id in definitions:
            source_root = root if name in ("xair_cfg", "xair_sym") else repo
            checksum, commit = repo_digest(repo, source_root=source_root)
            packages.append(package(spdx_id, name, version, upstream, license_id, checksum, commit))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    identity = hashlib.sha256("\n".join(str(item["checksums"][0]["checksumValue"]) for item in packages).encode("ascii")).hexdigest()
    if args.created:
        created = args.created
    else:
        import os
        epoch = os.environ.get("SOURCE_DATE_EPOCH")
        moment = dt.datetime.fromtimestamp(int(epoch), dt.timezone.utc) if epoch else dt.datetime.now(dt.timezone.utc)
        created = moment.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    try:
        created_time = dt.datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError as exc:
        parser.error(f"invalid SPDX creation timestamp: {exc}")
    if created_time.tzinfo is None:
        parser.error("SPDX creation timestamp must include a timezone")
    document = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": "XA-IR-AIRECE-v1", "documentNamespace": f"https://xair.local/spdx/{identity}",
        "creationInfo": {"created": created, "creators": ["Tool: xair-generate-sbom/2"]},
        "packages": packages,
        "relationships": [
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-XAIR"},
            {"spdxElementId": "SPDXRef-XAIR", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-XAIR-CFG"},
            {"spdxElementId": "SPDXRef-XAIR", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-XAIR-SYM"},
            {"spdxElementId": "SPDXRef-XAIR", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Zydis"},
            {"spdxElementId": "SPDXRef-XAIR", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Zycore"},
            {"spdxElementId": "SPDXRef-XAIR-SYM", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Z3"},
        ],
        "hasExtractedLicensingInfos": [{
            "licenseId": "LicenseRef-XAIR-Proprietary",
            "extractedText": "Copyright (c) 2026 Jaden Bowers. All rights reserved.",
            "name": "XA IR Proprietary License",
        }],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
