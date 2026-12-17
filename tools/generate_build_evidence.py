#!/usr/bin/env python3
"""Create build qualification evidence from four CTest JUnit reports."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import re
import subprocess
import xml.etree.ElementTree as et


REQUIRED_CONTRACTS = (
    "unsupported_instructions_explicit", "unknown_branches_fork", "calls_first_class",
    "win64_abi_correct", "provenance_complete", "concrete_z3_agree",
    "sparse_symbolic_memory", "call_models_invoked", "limits_report_incomplete",
    "parallel_work_not_duplicated", "cfg_recovery_provenance", "pe_import_identity",
    "serialization_deterministic",
)
COMPONENTS = {"xair", "xair_cfg", "xair_sym"}


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def strict_json(path: pathlib.Path) -> object:
    def object_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key in contract manifest: {key}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=object_without_duplicates)


def git_bytes(repo: pathlib.Path, *arguments: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repo), *arguments], check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout


def committed_file(repo: pathlib.Path, path: pathlib.Path) -> tuple[str, bytes]:
    repo = repo.resolve()
    path = path.resolve()
    try:
        relative = path.relative_to(repo).as_posix()
    except ValueError as exc:
        raise ValueError(f"contract source is outside its repository: {path}") from exc
    git_bytes(repo, "ls-files", "--error-unmatch", "--", relative)
    committed = git_bytes(repo, "show", f"HEAD:./{relative}")
    difference = subprocess.run(
        ["git", "-C", str(repo), "diff", "--quiet", "HEAD", "--", relative],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if difference.returncode != 0:
        raise ValueError(f"contract source does not match HEAD: {path}")
    return relative, committed


def c_code_without_comments_or_literals(source: str) -> str:
    result = list(source)
    index = 0
    state = "code"
    quote = ""
    while index < len(source):
        current = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""
        if state == "code":
            if current == "/" and following == "/":
                result[index] = result[index + 1] = " "
                index += 2
                state = "line-comment"
                continue
            if current == "/" and following == "*":
                result[index] = result[index + 1] = " "
                index += 2
                state = "block-comment"
                continue
            if current in {'"', "'"}:
                quote = current
                result[index] = " "
                index += 1
                state = "literal"
                continue
        elif state == "line-comment":
            if current == "\n":
                state = "code"
            else:
                result[index] = " "
            index += 1
            continue
        elif state == "block-comment":
            if current == "*" and following == "/":
                result[index] = result[index + 1] = " "
                index += 2
                state = "code"
                continue
            if current != "\n":
                result[index] = " "
            index += 1
            continue
        else:
            if current == "\\" and following:
                result[index] = " "
                if following != "\n":
                    result[index + 1] = " "
                index += 2
                continue
            result[index] = "\n" if current == "\n" else " "
            index += 1
            if current == quote:
                state = "code"
            continue
        index += 1
    return "".join(result)


def anchor_is_defined_and_invoked(source: str, function: str) -> tuple[bool, bool]:
    source = c_code_without_comments_or_literals(source)
    occurrence = re.compile(rf"\b{re.escape(function)}\s*\(")
    definition = re.compile(
        rf"(?m)^[ \t]*(?:static[ \t]+)?(?:const[ \t]+)?"
        rf"[A-Za-z_][A-Za-z0-9_]*(?:[ \t]+|\*)+{re.escape(function)}[ \t]*"
        rf"\([^;{{}}]*\)[ \t]*\{{"
    )
    definition_match = definition.search(source)
    if definition_match is None:
        return False, bool(occurrence.search(source))
    name_match = re.search(rf"\b{re.escape(function)}\b", definition_match.group(0))
    assert name_match is not None
    definition_name_start = definition_match.start() + name_match.start()
    invoked = any(match.start() != definition_name_start for match in occurrence.finditer(source))
    return True, invoked


def load_contract_manifest(
    path: pathlib.Path, roots: dict[str, pathlib.Path], commits: dict[str, str],
) -> tuple[dict[str, list[dict[str, str]]], list[dict[str, object]], str]:
    manifest_relative, _ = committed_file(roots["xair"], path)
    document = strict_json(path)
    if not isinstance(document, dict) or document.get("schema") != 1:
        raise ValueError("contract test manifest schema is invalid")
    contracts = document.get("contracts")
    if not isinstance(contracts, dict) or set(contracts) != set(REQUIRED_CONTRACTS):
        raise ValueError("contract test manifest must contain every required contract exactly once")
    normalized: dict[str, list[dict[str, str]]] = {}
    evidence: list[dict[str, object]] = []
    for contract in REQUIRED_CONTRACTS:
        anchors = contracts[contract]
        if not isinstance(anchors, list) or not anchors:
            raise ValueError(f"contract has no source anchors: {contract}")
        normalized[contract] = []
        seen: set[tuple[str, str, str, str]] = set()
        for anchor in anchors:
            if not isinstance(anchor, dict) or set(anchor) != {"component", "source", "function", "target"}:
                raise ValueError(f"invalid source anchor for contract: {contract}")
            if not all(isinstance(value, str) and value for value in anchor.values()):
                raise ValueError(f"empty source anchor field for contract: {contract}")
            component, source_name = anchor["component"], anchor["source"]
            function, target = anchor["function"], anchor["target"]
            if re.fullmatch(r"test_[A-Za-z0-9_]+", function) is None:
                raise ValueError(f"contract source anchor must name a test_ function: {contract}")
            if component not in COMPONENTS or re.fullmatch(r"[A-Za-z0-9_.+-]+", target) is None:
                raise ValueError(f"invalid source anchor identity for contract: {contract}")
            source_path = pathlib.PurePosixPath(source_name)
            if source_path.is_absolute() or ".." in source_path.parts or "\\" in source_name:
                raise ValueError(f"unsafe contract source path: {source_name}")
            identity = (component, source_name, function, target)
            if identity in seen:
                raise ValueError(f"duplicate source anchor for contract: {contract}")
            seen.add(identity)
            relative, contents = committed_file(roots[component], roots[component] / pathlib.Path(*source_path.parts))
            defined, invoked = anchor_is_defined_and_invoked(contents.decode("utf-8"), function)
            if not defined or not invoked:
                missing = "definition" if not defined else "invocation"
                raise ValueError(f"contract source anchor lacks {missing}: {contract}:{function}")
            normalized_anchor = {
                "component": component, "source": relative,
                "function": function, "target": target,
            }
            normalized[contract].append(normalized_anchor)
            evidence.append({
                "contract": contract, **normalized_anchor,
                "source_commit": commits[component],
                "source_sha256": hashlib.sha256(contents).hexdigest(),
                "defined": True, "invoked": True,
            })
    evidence.sort(key=lambda item: (str(item["contract"]), str(item["component"]), str(item["source"]), str(item["function"]), str(item["target"])))
    if manifest_relative != "qualification/contract-tests.json":
        raise ValueError("contract manifest must be qualification/contract-tests.json in xair")
    canonical_manifest = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return normalized, evidence, hashlib.sha256(canonical_manifest).hexdigest()


def parse_assignment(value: str) -> tuple[str, str, pathlib.Path]:
    parts = value.split("=", 2)
    if len(parts) != 3 or parts[0] not in {"windows", "linux"} or parts[1] not in {"Debug", "Release"}:
        raise argparse.ArgumentTypeError("record must be PLATFORM=CONFIGURATION=JUNIT")
    return parts[0], parts[1], pathlib.Path(parts[2])


def parse_stamp(value: str) -> tuple[str, pathlib.Path]:
    platform_name, separator, path = value.partition("=")
    if not separator or platform_name not in {"windows", "linux"}:
        raise argparse.ArgumentTypeError("strict stamp must be PLATFORM=PATH")
    return platform_name, pathlib.Path(path)


def parse_metadata(value: str) -> tuple[str, str, pathlib.Path]:
    return parse_assignment(value)


def junit(path: pathlib.Path) -> tuple[set[str], int]:
    root = et.parse(path).getroot()
    # CTest --output-junit emits a single suite. A disabled case can have
    # status="notrun" without a failure element.
    cases = root.findall("testcase")
    if root.tag != "testsuite" or not cases or cases != list(root.iter("testcase")):
        raise ValueError(f"expected a nonempty CTest JUnit suite: {path}")
    if root.get("tests") != str(len(cases)) or any(
        root.get(key, "0") != "0" for key in ("failures", "errors", "disabled", "skipped")
    ):
        raise ValueError(f"JUnit report contains failed, skipped or missing tests: {path}")
    passed: set[str] = set()
    for case in cases:
        name = case.get("name", "")
        if not name.strip() or name in passed:
            raise ValueError(f"JUnit report contains unnamed or duplicate tests: {path}")
        if case.get("status") != "run" or any(case.find(tag) is not None for tag in ("failure", "error", "skipped")):
            raise ValueError(f"JUnit test did not pass: {path}: {name}")
        passed.add(name)
    return passed, len(cases)


def git_commit(path: pathlib.Path) -> str:
    return subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip().lower()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="append", type=parse_assignment, required=True)
    parser.add_argument("--strict-build-stamp", action="append", type=parse_stamp, required=True)
    parser.add_argument("--metadata", action="append", type=parse_metadata, required=True)
    parser.add_argument("--xair-root", type=pathlib.Path, required=True)
    parser.add_argument("--cfg-root", type=pathlib.Path, required=True)
    parser.add_argument("--sym-root", type=pathlib.Path, required=True)
    parser.add_argument("--contract-manifest", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    records = {(platform_name, config): path for platform_name, config, path in args.record}
    metadata_paths = {(platform_name, config): path for platform_name, config, path in args.metadata}
    stamps = dict(args.strict_build_stamp)
    for values, mapping in ((args.record, records), (args.metadata, metadata_paths), (args.strict_build_stamp, stamps)):
        if len(values) != len(mapping) or len(set(path.resolve() for path in mapping.values())) != len(values):
            parser.error("duplicate build evidence assignment or reused evidence file")
    if set(records) != {(p, c) for p in ("windows", "linux") for c in ("Debug", "Release")}:
        parser.error("exactly one Windows/Linux Debug/Release record is required")
    if set(metadata_paths) != set(records):
        parser.error("build metadata is required for every JUnit record")
    if set(stamps) != {"windows", "linux"}:
        parser.error("strict warning stamps are required for Windows and Linux")
    roots = {"xair": args.xair_root, "xair_cfg": args.cfg_root, "xair_sym": args.sym_root}
    commits = {component: git_commit(root) for component, root in roots.items()}
    try:
        contract_sources, contract_anchors, contract_manifest_hash = load_contract_manifest(
            args.contract_manifest, roots, commits,
        )
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))
    platforms: dict[str, object] = {}
    all_passed_names: set[str] | None = None
    for platform_name in ("windows", "linux"):
        platform_record: dict[str, object] = {}
        for config in ("Debug", "Release"):
            path = records[(platform_name, config)]
            try:
                passed, count = junit(path)
                metadata = strict_json(metadata_paths[(platform_name, config)])
                if (not isinstance(metadata, dict) or metadata.get("schema") != 1
                        or metadata.get("platform") != platform_name or metadata.get("configuration") != config
                        or metadata.get("strict_warnings") is not True or metadata.get("build_all") is not True
                        or metadata.get("static_msvc_runtime") is not (platform_name == "windows")):
                    raise ValueError(f"invalid build metadata: {metadata_paths[(platform_name, config)]}")
            except (OSError, ValueError, et.ParseError) as exc:
                parser.error(str(exc))
            all_passed_names = passed if all_passed_names is None else all_passed_names & passed
            platform_record[config] = {
                "ctest_passed": True, "tests": count, "junit_sha256": sha256(path),
                "test_names": sorted(passed), "build_metadata": metadata,
                "build_metadata_sha256": sha256(metadata_paths[(platform_name, config)]),
            }
        stamp = stamps[platform_name]
        if not stamp.is_file() or stamp.read_text(encoding="utf-8") != "strict warnings build passed\n":
            parser.error(f"strict warning build stamp is missing or invalid: {stamp}")
        platform_record["strict_warnings_passed"] = True
        platform_record["strict_build_stamp_sha256"] = sha256(stamp)
        platforms[platform_name] = platform_record
    passed_names = all_passed_names or set()
    contract = {
        key: all(anchor["target"] in passed_names for anchor in anchors)
        for key, anchors in contract_sources.items()
    }
    document = {
        "schema": 2, "generator": "xair-build-qualification/2",
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "source_commits": commits,
        "platforms": platforms, "contract_tests": contract,
        "contract_manifest_schema": 1,
        "contract_manifest_commit": commits["xair"],
        "contract_manifest_sha256": contract_manifest_hash,
        "contract_test_sources": contract_sources,
        "contract_test_anchors": contract_anchors,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(document, indent=2, sort_keys=True))
    return 0 if all(contract.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
