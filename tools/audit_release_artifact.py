#!/usr/bin/env python3
"""Audit reproducible release binaries, symbols, linkage, versions, and SBOM."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import re
import shutil
import struct
import subprocess

from qualification_common import load_source_commits


EXPECTED_PACKAGES = {"xair", "xair_cfg", "xair_sym", "Zydis", "Zycore", "Z3"}
EXPECTED_PACKAGE_METADATA = {
    "xair": ("SPDXRef-XAIR", "LicenseRef-XAIR-Proprietary"),
    "xair_cfg": ("SPDXRef-XAIR-CFG", "LicenseRef-XAIR-Proprietary"),
    "xair_sym": ("SPDXRef-XAIR-SYM", "LicenseRef-XAIR-Proprietary"),
    "Zydis": ("SPDXRef-Zydis", "MIT"),
    "Zycore": ("SPDXRef-Zycore", "MIT"),
    "Z3": ("SPDXRef-Z3", "MIT"),
}
EXPECTED_RELATIONSHIPS = {
    ("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-XAIR"),
    ("SPDXRef-XAIR", "CONTAINS", "SPDXRef-XAIR-CFG"),
    ("SPDXRef-XAIR", "CONTAINS", "SPDXRef-XAIR-SYM"),
    ("SPDXRef-XAIR", "DEPENDS_ON", "SPDXRef-Zydis"),
    ("SPDXRef-XAIR", "DEPENDS_ON", "SPDXRef-Zycore"),
    ("SPDXRef-XAIR-SYM", "DEPENDS_ON", "SPDXRef-Z3"),
}
EXPECTED_WINDOWS_CODEVIEW_OBJECTS = {
    "CMakeFiles\\xair.dir\\src\\xair.c.obj",
    "CMakeFiles\\xair.dir\\src\\xair_binary.c.obj",
    "CMakeFiles\\xair.dir\\src\\xair_frontend.c.obj",
    "CMakeFiles\\xair.dir\\src\\xair_platform.c.obj",
    "CMakeFiles\\xair.dir\\src\\xair_vex.c.obj",
    "CMakeFiles\\xair.dir\\src\\xair_x86_decode.c.obj",
    "CMakeFiles\\xair.dir\\src\\xair_x86_decode_zydis.c.obj",
    "CMakeFiles\\xair_cli.dir\\tools\\xair_cli.c.obj",
    *{
        f"xair_cfg\\CMakeFiles\\xair_cfg.dir\\src\\{name}.c.obj"
        for name in (
            "xair_cfg", "xair_cfg_analysis", "xair_cfg_builder", "xair_cfg_cache",
            "xair_cfg_calls", "xair_cfg_decode", "xair_cfg_decode_zydis",
            "xair_cfg_decode_zydis_mini", "xair_cfg_decoder", "xair_cfg_functions",
            "xair_cfg_imports", "xair_cfg_indirect", "xair_cfg_ir", "xair_cfg_roots",
            "xair_cfg_verify",
        )
    },
    *{
        f"xair_sym\\CMakeFiles\\xair_sym.dir\\src\\{name}.c.obj"
        for name in (
            "xair_sym_capabilities", "xair_sym_concolic", "xair_sym_core",
            "xair_sym_environment", "xair_sym_exec", "xair_sym_memory",
            "xair_sym_parallel", "xair_sym_program", "xair_sym_snapshot",
            "xair_sym_solver_z3", "xair_sym_taint",
        )
    },
}


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def coff_section_names(body: bytes) -> set[str]:
    if len(body) < 20:
        return set()
    machine, section_count = struct.unpack_from("<HH", body)
    if machine == 0 and section_count == 0xFFFF:
        if len(body) < 56:
            return set()
        section_count = struct.unpack_from("<L", body, 44)[0]
        section_offset = 56
    else:
        optional_size = struct.unpack_from("<H", body, 16)[0]
        section_offset = 20 + optional_size
    if section_count > 4096 or section_offset + section_count * 40 > len(body):
        return set()
    return {
        body[offset:offset + 8].split(b"\0", 1)[0].decode("ascii", errors="replace")
        for offset in range(section_offset, section_offset + section_count * 40, 40)
    }


def windows_codeview_archive(path: pathlib.Path) -> dict[str, object]:
    data = path.read_bytes()
    if not data.startswith(b"!<arch>\n"):
        return {"valid": False, "object_count": 0, "objects": []}
    offset = 8
    long_names = b""
    objects: list[str] = []
    codeview_objects = 0
    while offset < len(data):
        if offset + 60 > len(data):
            return {"valid": False, "object_count": len(objects), "objects": objects}
        header = data[offset:offset + 60]
        if header[58:60] != b"`\n":
            return {"valid": False, "object_count": len(objects), "objects": objects}
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError:
            return {"valid": False, "object_count": len(objects), "objects": objects}
        body_start = offset + 60
        body_end = body_start + size
        if body_end > len(data):
            return {"valid": False, "object_count": len(objects), "objects": objects}
        raw_name = header[:16].decode("ascii", errors="replace").rstrip()
        body = data[body_start:body_end]
        if raw_name == "//":
            long_names = body
        elif raw_name != "/":
            if raw_name.startswith("/") and raw_name[1:].isdigit():
                name_offset = int(raw_name[1:])
                if name_offset >= len(long_names):
                    return {"valid": False, "object_count": len(objects), "objects": objects}
                nul_end = long_names.find(b"\0", name_offset)
                slash_end = long_names.find(b"/\n", name_offset)
                endings = [end for end in (nul_end, slash_end) if end >= 0]
                name_end = min(endings) if endings else -1
                if name_end < 0:
                    return {"valid": False, "object_count": len(objects), "objects": objects}
                name = long_names[name_offset:name_end].decode("utf-8", errors="replace")
            else:
                name = raw_name.rstrip("/")
            name = name.replace("/", "\\")
            objects.append(name)
            if ".debug$S" in coff_section_names(body):
                codeview_objects += 1
        offset = body_end + (size & 1)
    expected = sorted(EXPECTED_WINDOWS_CODEVIEW_OBJECTS)
    sorted_objects = sorted(objects)
    return {
        "valid": sorted_objects == expected and codeview_objects == len(expected),
        "object_count": len(objects), "codeview_object_count": codeview_objects,
        "objects": sorted_objects,
    }


def dependencies(path: pathlib.Path) -> tuple[list[str], bool]:
    dumpbin = shutil.which("dumpbin")
    if dumpbin:
        result = subprocess.run([dumpbin, "/DEPENDENTS", str(path)], capture_output=True, text=True, check=True)
        return sorted(set(match.lower() for match in re.findall(r"^\s+([A-Za-z0-9_.+-]+\.dll)\s*$", result.stdout, re.MULTILINE))), True
    objdump = shutil.which("objdump")
    if objdump:
        result = subprocess.run([objdump, "-p", str(path)], capture_output=True, text=True, check=True)
        names = re.findall(r"DLL Name:\s*(\S+)", result.stdout)
        names.extend(re.findall(r"^\s*NEEDED\s+(\S+)", result.stdout, re.MULTILINE))
        return sorted(set(match.lower() for match in names)), True
    return [], False


def expected_runtime(name: str, platform_name: str) -> bool:
    if platform_name == "windows":
        if re.match(r"^api-ms-win-(?:core|security|eventing)-", name):
            return True
        return name in {
            "advapi32.dll", "bcrypt.dll", "crypt32.dll", "dbghelp.dll", "kernel32.dll",
            "ntdll.dll", "ole32.dll", "shell32.dll", "user32.dll", "userenv.dll", "ws2_32.dll",
        }
    return bool(re.match(r"^(?:libc|libm|libpthread|libdl|librt|libgcc_s|libstdc\+\+|ld-linux)[-.].*", name))


def valid_sbom(sbom: object, zydis_version: str, zycore_version: str, z3_version: str) -> bool:
    if (
        not isinstance(sbom, dict) or sbom.get("spdxVersion") != "SPDX-2.3"
        or sbom.get("dataLicense") != "CC0-1.0"
        or sbom.get("SPDXID") != "SPDXRef-DOCUMENT"
        or sbom.get("name") != "XA-IR-AIRECE-v1"
    ):
        return False
    creation = sbom.get("creationInfo")
    if not isinstance(creation, dict) or creation.get("creators") != ["Tool: xair-generate-sbom/2"]:
        return False
    try:
        created = dt.datetime.fromisoformat(str(creation.get("created", "")).replace("Z", "+00:00"))
    except ValueError:
        return False
    if created.tzinfo is None:
        return False
    packages = sbom.get("packages")
    if (
        not isinstance(packages, list)
        or len(packages) != len(EXPECTED_PACKAGES)
        or not all(isinstance(item, dict) for item in packages)
        or {item.get("name") for item in packages} != EXPECTED_PACKAGES
    ):
        return False
    by_name = {item["name"]: item for item in packages}
    if (
        by_name["Zydis"].get("versionInfo") != zydis_version
        or by_name["Zycore"].get("versionInfo") != zycore_version
        or by_name["Z3"].get("versionInfo") != z3_version
        or any(not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", str(item.get("versionInfo", ""))) for item in packages)
    ):
        return False
    checksum_values: list[str] = []
    for item in packages:
        expected_id, expected_license = EXPECTED_PACKAGE_METADATA[item["name"]]
        if (
            item.get("SPDXID") != expected_id or item.get("filesAnalyzed") is not False
            or item.get("licenseDeclared") != expected_license
            or item.get("licenseConcluded") != expected_license
        ):
            return False
        checksums = item.get("checksums")
        refs = item.get("externalRefs")
        if (
            not isinstance(checksums, list) or len(checksums) != 1
            or not isinstance(checksums[0], dict)
            or checksums[0].get("algorithm") != "SHA256"
            or not re.fullmatch(r"[0-9a-f]{64}", str(checksums[0].get("checksumValue", "")))
        ):
            return False
        if (
            not isinstance(refs, list) or len(refs) != 1
            or not isinstance(refs[0], dict)
            or refs[0].get("referenceCategory") != "OTHER"
            or refs[0].get("referenceType") != "xair-vcs-commit"
            or not re.fullmatch(r"[0-9a-f]{40}", str(refs[0].get("referenceLocator", "")))
        ):
            return False
        checksum_values.append(str(checksums[0]["checksumValue"]))
    identity = hashlib.sha256("\n".join(checksum_values).encode("ascii")).hexdigest()
    if sbom.get("documentNamespace") != f"https://xair.local/spdx/{identity}":
        return False
    relationships = {
        (item.get("spdxElementId"), item.get("relationshipType"), item.get("relatedSpdxElement"))
        for item in sbom.get("relationships", []) if isinstance(item, dict)
    }
    extracted = sbom.get("hasExtractedLicensingInfos")
    if not isinstance(extracted, list) or len(extracted) != 1 or not isinstance(extracted[0], dict):
        return False
    license_record = extracted[0]
    return (
        relationships == EXPECTED_RELATIONSHIPS
        and license_record.get("licenseId") == "LicenseRef-XAIR-Proprietary"
        and license_record.get("name") == "XA IR Proprietary License"
        and "All rights reserved" in str(license_record.get("extractedText", ""))
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--platform", choices=("windows", "linux"), required=True)
    parser.add_argument("--artifact", type=pathlib.Path, required=True)
    parser.add_argument("--second-clean-build", type=pathlib.Path, required=True)
    parser.add_argument("--symbols", type=pathlib.Path, required=True)
    parser.add_argument("--second-symbols", type=pathlib.Path, required=True)
    parser.add_argument("--version-tool", type=pathlib.Path, required=True)
    parser.add_argument("--license-audit", type=pathlib.Path, required=True)
    parser.add_argument("--sbom", type=pathlib.Path, required=True)
    parser.add_argument("--zydis-version", required=True)
    parser.add_argument("--zycore-version", required=True)
    parser.add_argument("--z3-version", required=True)
    parser.add_argument("--semantics-version", required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--source-commits", type=pathlib.Path, required=True)
    parser.add_argument("--build-metadata", type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        commits = load_source_commits(args.source_commits)
        build_metadata = json.loads(args.build_metadata.read_text(encoding="utf-8"))
        deps, dependency_inspection_available = dependencies(args.artifact)
        version_result = subprocess.run([str(args.version_tool.resolve()), "--version", "--json"], capture_output=True, text=True, check=False)
        version = json.loads(version_result.stdout) if version_result.returncode == 0 else {}
        audit = json.loads(args.license_audit.read_text(encoding="utf-8"))
        sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
        size_mib = args.artifact.stat().st_size / (1024 * 1024)
        first_hash, second_hash = sha256(args.artifact), sha256(args.second_clean_build)
        first_symbols_hash, second_symbols_hash = sha256(args.symbols), sha256(args.second_symbols)
        symbol_archive = windows_codeview_archive(args.symbols) if args.platform == "windows" else None
        second_symbol_archive = windows_codeview_archive(args.second_symbols) if args.platform == "windows" else None
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    unexpected = [name for name in deps if not expected_runtime(name, args.platform)]
    metadata_dependencies = build_metadata.get("dependency_commits", {}) if isinstance(build_metadata, dict) else {}
    if not isinstance(metadata_dependencies, dict):
        metadata_dependencies = {}
    build_metadata_valid = (
        isinstance(build_metadata, dict) and build_metadata.get("schema") == 1
        and build_metadata.get("platform") == args.platform
        and build_metadata.get("compiler") == ("cl" if args.platform == "windows" else "gcc")
        and build_metadata.get("configuration") == "Release"
        and isinstance(build_metadata.get("source_date_epoch"), int)
        and build_metadata.get("source_date_epoch", -1) >= 0
        and build_metadata.get("reproducible_build") is True
        and build_metadata.get("strict_warnings") is True
        and build_metadata.get("static_dependencies") is True
        and (args.platform != "windows" or build_metadata.get("static_msvc_runtime") is True)
        and all(re.fullmatch(r"[0-9a-f]{40}", str(value)) for value in metadata_dependencies.values())
        and set(metadata_dependencies) == {"zydis", "zycore", "z3"}
    )
    packages_by_name = {
        item.get("name"): item for item in sbom.get("packages", []) if isinstance(item, dict)
    } if isinstance(sbom, dict) else {}
    def package_commit(name: str) -> object:
        refs = packages_by_name.get(name, {}).get("externalRefs", [])
        return refs[0].get("referenceLocator") if isinstance(refs, list) and refs and isinstance(refs[0], dict) else None
    sbom_provenance_matches = (
        package_commit("xair") == commits["xair"]
        and package_commit("xair_cfg") == commits["xair_cfg"]
        and package_commit("xair_sym") == commits["xair_sym"]
        and package_commit("Zydis") == metadata_dependencies.get("zydis")
        and package_commit("Zycore") == metadata_dependencies.get("zycore")
        and package_commit("Z3") == metadata_dependencies.get("z3")
    )
    version_valid = isinstance(version, dict) and version == {
        "schema": 1,
        "xair_ir": packages_by_name.get("xair", {}).get("versionInfo"),
        "xair_cfg": "xair.cfg.v1",
        "xair_cfg_component": packages_by_name.get("xair_cfg", {}).get("versionInfo"),
        "xair_sym": packages_by_name.get("xair_sym", {}).get("versionInfo"),
        "semantics": args.semantics_version, "zydis": args.zydis_version, "z3": args.z3_version,
        "target": "pe32+-x86_64", "zydis_static": True, "z3_static": True,
        "msvc_static_runtime": args.platform == "windows",
    }
    static_dependencies = version_valid and not any(fragment in name for name in deps for fragment in ("zydis", "zycore", "z3"))
    report = {
        "schema": 2, "generator": "xair-audit-release-artifact/2",
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "platform": args.platform, "stripped_binary_mib": size_mib,
        "source_commits": commits,
        "build_metadata": build_metadata, "build_metadata_sha256": sha256(args.build_metadata),
        "build_metadata_valid": build_metadata_valid,
        "artifact_sha256": first_hash, "second_clean_build_sha256": second_hash,
        "symbols_sha256": first_symbols_hash, "second_symbols_sha256": second_symbols_hash,
        "normalized_build_hashes_match": first_hash == second_hash,
        "symbols_reproducible": first_symbols_hash == second_symbols_hash,
        "symbols_format": "coff-codeview-archive" if args.platform == "windows" else "gnu-debug-file",
        "symbol_archive_valid": (
            symbol_archive.get("valid") is True and symbol_archive == second_symbol_archive
            if symbol_archive is not None and second_symbol_archive is not None else None
        ),
        "symbol_object_count": symbol_archive.get("object_count") if symbol_archive is not None else None,
        "runtime_dependencies": deps, "dependency_inspection_available": dependency_inspection_available,
        "unexpected_runtime_dependencies": unexpected,
        "license_audit_passed": audit.get("schema") == 2 and audit.get("generator") == "xair-audit-licenses/2" and audit.get("license_audit_passed") is True,
        "sbom_valid": valid_sbom(sbom, args.zydis_version, args.zycore_version, args.z3_version),
        "sbom_provenance_matches": sbom_provenance_matches,
        "sbom_sha256": sha256(args.sbom), "version": version, "version_valid": version_valid,
        "static_dependencies": static_dependencies,
        "static_msvc_runtime": version.get("msvc_static_runtime") is True if args.platform == "windows" else None,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    passed = (
        size_mib <= 75 and dependency_inspection_available and not unexpected
        and report["license_audit_passed"] and report["sbom_valid"]
        and report["sbom_provenance_matches"]
        and report["normalized_build_hashes_match"] and report["symbols_reproducible"]
        and (args.platform != "windows" or report["symbol_archive_valid"] is True)
        and report["version_valid"] and report["static_dependencies"]
        and report["build_metadata_valid"]
        and (args.platform != "windows" or report["static_msvc_runtime"] is True)
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
