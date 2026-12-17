#!/usr/bin/env python3
"""Fail-closed validator for source-bound XA IR AIRECE v1 evidence."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import pathlib
import re
import sys


REQUIRED_STOP_SHIP = (
    "unsupported_instructions_explicit", "unknown_branches_fork", "calls_first_class",
    "win64_abi_correct", "provenance_complete", "concrete_z3_agree",
    "sparse_symbolic_memory", "call_models_invoked", "limits_report_incomplete",
    "parallel_work_not_duplicated", "cfg_recovery_provenance", "pe_import_identity",
    "static_dependencies", "serialization_deterministic", "opaque_evidence_labeled",
)
BUILD_CONTRACTS = tuple(
    key for key in REQUIRED_STOP_SHIP
    if key not in {"static_dependencies", "opaque_evidence_labeled"}
)
CONTRACT_MANIFEST_PATH = pathlib.Path(__file__).resolve().parents[1] / "qualification" / "contract-tests.json"
REQUIRED_CORPUS_CATEGORIES = (
    "msvc-debug", "msvc-release", "clang-cl", "mingw", "c", "cpp",
    "o0", "o1", "o2", "ox", "exceptions-rtti", "switch-heavy",
    "static-crt", "dynamic-crt", "drivers", "dlls", "packed", "obfuscated",
)
EXPECTED = {
    "builds.json": (2, "xair-build-qualification/2"),
    "fuzz.json": (2, "xair-merge-fuzz-evidence/2"),
    "corpus.json": (2, "xair-qualify-corpus/2"),
    "coverage.json": (2, "xair-check-coverage/2"),
    "performance.json": (2, "xair-run-performance-qualification/2"),
    "release.json": (2, "xair-merge-release-evidence/2"),
    "stop-ship.json": (2, "xair-generate-stop-ship-evidence/2"),
}

COVERAGE_LINE_MIN = 85.0
COVERAGE_BRANCH_MIN = 70.0


def strict_json(path: pathlib.Path) -> object:
    def object_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            require(key not in result, f"duplicate JSON key in {path.name}: {key}")
            result[key] = value
        return result

    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=object_without_duplicates)
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"cannot read {path.name}: {exc}") from exc


def canonical_contract_sources() -> tuple[dict[str, list[dict[str, str]]], str]:
    document = strict_json(CONTRACT_MANIFEST_PATH)
    require(isinstance(document, dict) and document.get("schema") == 1, "contract test manifest schema is invalid")
    contracts = document.get("contracts")
    require(isinstance(contracts, dict) and set(contracts) == set(BUILD_CONTRACTS), "contract test manifest set is invalid")
    normalized: dict[str, list[dict[str, str]]] = {}
    for contract in BUILD_CONTRACTS:
        anchors = contracts[contract]
        require(isinstance(anchors, list) and anchors, f"contract test manifest has no anchors: {contract}")
        normalized[contract] = []
        for anchor in anchors:
            require(isinstance(anchor, dict) and set(anchor) == {"component", "source", "function", "target"}, f"invalid canonical contract anchor: {contract}")
            require(all(isinstance(value, str) and value for value in anchor.values()), f"empty canonical contract anchor: {contract}")
            require(re.fullmatch(r"test_[A-Za-z0-9_]+", anchor["function"]) is not None, f"canonical contract anchor is not a test function: {contract}")
            normalized[contract].append(dict(anchor))
    canonical_manifest = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return normalized, hashlib.sha256(canonical_manifest).hexdigest()


def expected_stop_ship_references() -> dict[str, list[dict[str, object]]]:
    build_assertions = tuple(
        key for key in REQUIRED_STOP_SHIP
        if key not in {"static_dependencies", "opaque_evidence_labeled"}
    )
    references = {
        key: [{"file": "builds.json", "pointer": f"/contract_tests/{key}", "equals": True}]
        for key in build_assertions
    }
    references["static_dependencies"] = [
        {"file": "release.json", "pointer": "/platforms/windows/static_dependencies", "equals": True},
        {"file": "release.json", "pointer": "/platforms/linux/static_dependencies", "equals": True},
        {"file": "release.json", "pointer": "/platforms/windows/static_msvc_runtime", "equals": True},
    ]
    references["opaque_evidence_labeled"] = [
        {"file": "corpus.json", "pointer": "/packed_samples_incomplete", "equals": True},
        {"file": "corpus.json", "pointer": "/accounting_consistent", "equals": True},
    ]
    return references


class EvidenceError(RuntimeError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def load(path: pathlib.Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"cannot read {path.name}: {exc}") from exc
    require(isinstance(value, dict), f"{path.name} must contain a JSON object")
    return value


def sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def timestamp(value: object, label: str) -> dt.datetime:
    require(isinstance(value, str), f"{label} has no timestamp")
    try:
        result = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EvidenceError(f"{label} timestamp is invalid") from exc
    require(result.tzinfo is not None, f"{label} timestamp lacks timezone")
    return result.astimezone(dt.timezone.utc)


def number(value: object, label: str) -> float:
    require(not isinstance(value, bool), f"{label} is not numeric")
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise EvidenceError(f"{label} is not numeric") from exc
    require(math.isfinite(result), f"{label} is not finite")
    return result


def integer(value: object, label: str) -> int:
    require(isinstance(value, int) and not isinstance(value, bool) and value >= 0, f"{label} is not a nonnegative integer")
    return value


def pointer(document: object, value: str) -> object:
    require(isinstance(value, str) and value.startswith("/"), f"invalid JSON pointer: {value!r}")
    current = document
    for raw in value.split("/")[1:]:
        key = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and key in current:
            current = current[key]
        elif isinstance(current, list) and key.isdigit() and int(key) < len(current):
            current = current[int(key)]
        else:
            raise EvidenceError(f"JSON pointer does not resolve: {value}")
    return current


def validate_manifest(results: pathlib.Path, max_age_days: int) -> tuple[dict, dict[str, dict]]:
    manifest = load(results / "manifest.json")
    require(manifest.get("schema") == 2 and manifest.get("generator") == "xair-generate-qualification-manifest/2", "qualification manifest schema/generator mismatch")
    require(re.fullmatch(r"[0-9a-f]{64}", str(manifest.get("qualification_id", ""))) is not None, "qualification ID is invalid")
    now = dt.datetime.now(dt.timezone.utc)
    generated = timestamp(manifest.get("generated_at"), "manifest")
    require(generated <= now + dt.timedelta(minutes=5), "manifest is future-dated")
    require(now - generated <= dt.timedelta(days=max_age_days), "qualification evidence is stale")
    commits = manifest.get("source_commits")
    require(isinstance(commits, dict) and set(commits) == {"xair", "xair_cfg", "xair_sym"}, "manifest source commits are incomplete")
    require(all(re.fullmatch(r"[0-9a-f]{40}", str(value)) for value in commits.values()), "manifest source commit is invalid")
    options = manifest.get("build_options")
    require(isinstance(options, dict) and bool(options), "manifest build options are missing")
    option_bytes = json.dumps(options, sort_keys=True, separators=(",", ":")).encode("utf-8")
    require(hashlib.sha256(option_bytes).hexdigest() == manifest.get("build_options_sha256"), "build options hash mismatch")
    host = manifest.get("host")
    require(isinstance(host, dict) and bool(host), "manifest host is missing")
    host_bytes = json.dumps(host, sort_keys=True, separators=(",", ":")).encode("utf-8")
    require(hashlib.sha256(host_bytes).hexdigest() == manifest.get("host_fingerprint"), "manifest host fingerprint mismatch")
    files = manifest.get("files")
    require(isinstance(files, dict) and set(files) == set(EXPECTED), "manifest evidence file set mismatch")
    identity_input = json.dumps(
        {"source_commits": commits, "build_options": options, "files": files},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    require(hashlib.sha256(identity_input).hexdigest() == manifest.get("qualification_id"), "qualification ID does not match manifest contents")
    documents: dict[str, dict] = {}
    for name, expected in EXPECTED.items():
        path = results / name
        record = files.get(name)
        require(isinstance(record, dict), f"manifest record is missing for {name}")
        require(record.get("sha256") == sha256(path), f"{name} hash does not match manifest")
        require(record.get("bytes") == path.stat().st_size, f"{name} size does not match manifest")
        document = load(path)
        require((document.get("schema"), document.get("generator")) == expected, f"{name} schema/generator mismatch")
        require((record.get("schema"), record.get("generator")) == expected, f"manifest metadata mismatch for {name}")
        record_time = timestamp(document.get("generated_at"), name)
        require(record_time <= generated + dt.timedelta(minutes=5), f"{name} was generated after manifest")
        require(now - record_time <= dt.timedelta(days=max_age_days), f"{name} is stale")
        documents[name] = document
    return manifest, documents


def validate(results: pathlib.Path, max_age_days: int = 30) -> None:
    manifest, documents = validate_manifest(results, max_age_days)
    for name, document in documents.items():
        require(document.get("source_commits") == manifest["source_commits"], f"{name} source commits do not match manifest")
    builds = documents["builds.json"]
    passed_by_configuration: list[set[str]] = []
    for platform_name in ("windows", "linux"):
        record = builds.get("platforms", {}).get(platform_name, {})
        for configuration in ("Debug", "Release"):
            config = record.get(configuration, {})
            for digest in ("junit_sha256", "build_metadata_sha256"):
                value = config.get(digest)
                require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
                        f"{platform_name} {configuration} invalid {digest}")
            require(config.get("ctest_passed") is True, f"{platform_name} {configuration} CTest did not pass")
            require(integer(config.get("tests", -1), f"{platform_name} {configuration} test count") > 0, f"{platform_name} {configuration} ran no tests")
            test_names = config.get("test_names")
            require(isinstance(test_names, list) and len(test_names) == len(set(test_names)) and all(isinstance(name, str) and name for name in test_names), f"{platform_name} {configuration} test inventory is invalid")
            require(len(test_names) == config["tests"], f"{platform_name} {configuration} test inventory count mismatch")
            passed_by_configuration.append(set(test_names))
            metadata = config.get("build_metadata", {})
            require(metadata.get("schema") == 1 and metadata.get("build_all") is True,
                    f"{platform_name} {configuration} missing full build metadata")
            require(metadata.get("platform") == platform_name and metadata.get("configuration") == configuration and metadata.get("strict_warnings") is True, f"{platform_name} {configuration} build metadata is invalid")
            require(platform_name != "windows" or metadata.get("static_msvc_runtime") is True, f"{platform_name} {configuration} did not use the static CRT")
        require(record.get("strict_warnings_passed") is True, f"{platform_name} strict warnings did not pass")
        require(record.get("strict_build_stamp_sha256") in (
            hashlib.sha256(b"strict warnings build passed" + ending).hexdigest() for ending in (b"\n", b"\r\n")
        ), f"{platform_name} strict build stamp is invalid")
    canonical_sources, canonical_manifest_hash = canonical_contract_sources()
    require(builds.get("contract_manifest_schema") == 1, "build evidence contract manifest schema is invalid")
    require(builds.get("contract_manifest_commit") == manifest["source_commits"]["xair"], "build evidence contract manifest commit mismatch")
    require(builds.get("contract_manifest_sha256") == canonical_manifest_hash, "build evidence contract manifest hash mismatch")
    require(builds.get("contract_test_sources") == canonical_sources, "build evidence contract source map is noncanonical")
    contract_tests = builds.get("contract_tests")
    require(isinstance(contract_tests, dict) and set(contract_tests) == set(BUILD_CONTRACTS), "build evidence contract result set is invalid")
    require(all(contract_tests[contract] is True for contract in BUILD_CONTRACTS), "one or more build contract tests failed")
    raw_anchors = builds.get("contract_test_anchors")
    require(isinstance(raw_anchors, list), "build evidence contract anchors are missing")
    actual_anchors: dict[tuple[str, str, str, str, str], dict] = {}
    source_hashes: dict[tuple[str, str, str], str] = {}
    for anchor in raw_anchors:
        require(isinstance(anchor, dict) and set(anchor) == {
            "contract", "component", "source", "function", "target",
            "source_commit", "source_sha256", "defined", "invoked",
        }, "build evidence contains an invalid contract anchor")
        contract, component = anchor.get("contract"), anchor.get("component")
        source, function, target = anchor.get("source"), anchor.get("function"), anchor.get("target")
        require(all(isinstance(value, str) and value for value in (contract, component, source, function, target)), "build evidence contract anchor identity is invalid")
        identity = (contract, component, source, function, target)
        require(identity not in actual_anchors, "build evidence contains a duplicate contract anchor")
        require(component in manifest["source_commits"] and anchor.get("source_commit") == manifest["source_commits"][component], "build evidence contract anchor commit mismatch")
        source_hash = anchor.get("source_sha256")
        require(re.fullmatch(r"[0-9a-f]{64}", str(source_hash)) is not None, "build evidence contract anchor source hash is invalid")
        require(anchor.get("defined") is True and anchor.get("invoked") is True, "build evidence contract anchor was not defined and invoked")
        require(all(target in passed for passed in passed_by_configuration), f"contract anchor target did not pass every canonical build: {target}")
        source_identity = (component, source, anchor["source_commit"])
        require(source_identity not in source_hashes or source_hashes[source_identity] == source_hash, "build evidence has inconsistent hashes for one contract source")
        source_hashes[source_identity] = source_hash
        actual_anchors[identity] = anchor
    expected_identities = {
        (contract, anchor["component"], anchor["source"], anchor["function"], anchor["target"])
        for contract, anchors in canonical_sources.items() for anchor in anchors
    }
    require(set(actual_anchors) == expected_identities, "build evidence contract anchor set is noncanonical")

    fuzz = documents["fuzz.json"]
    require(fuzz.get("errors") == [], "fuzz merge contains errors")
    for target_name in ("pe_loader", "elf_loader", "zydis_boundary", "cfg_builder", "ir_deserializer", "ir_verifier", "canonicalizer", "snapshot_loader", "expression_builder"):
        record = fuzz.get("targets", {}).get(target_name, {})
        require(number(record.get("aggregate_cpu_hours"), f"{target_name} CPU hours") >= 24.0, f"{target_name} has less than 24 aggregate CPU-hours")
        require(record.get("sanitizers") == ["address", "undefined"], f"{target_name} lacks ASan/UBSan evidence")
        require(record.get("all_processes_exited_zero") is True, f"{target_name} has a nonzero process exit")
        require(record.get("timeout_behavior_clean") is True and record.get("oom_behavior_clean") is True, f"{target_name} timeout/OOM handling is not clean")
        require(integer(record.get("outstanding_reproducible_crashes", -1), f"{target_name} crash count") == 0, f"{target_name} has an outstanding crash")
        artifact_counts = record.get("artifact_counts")
        require(isinstance(artifact_counts, dict) and set(artifact_counts) == {"crash", "timeout", "oom", "leak", "other"}, f"{target_name} artifact accounting is incomplete")
        artifact_total = sum(integer(artifact_counts[kind], f"{target_name} {kind} artifact count") for kind in artifact_counts)
        require(artifact_total == integer(record.get("artifact_count", -1), f"{target_name} artifact total") == 0, f"{target_name} has an artifact or inconsistent artifact accounting")
        require(re.fullmatch(r"[0-9a-f]{64}", str(record.get("executable_sha256", ""))) is not None, f"{target_name} executable hash is invalid")
        require(integer(record.get("process_runs", -1), f"{target_name} process count") > 0, f"{target_name} did not run")
        require(integer(record.get("shards", -1), f"{target_name} shard count") >= 2, f"{target_name} lacks two independent shards")
        for field in ("input_corpus_sha256", "output_corpus_sha256"):
            hashes = record.get(field)
            require(isinstance(hashes, list) and len(hashes) == record["shards"] and all(re.fullmatch(r"[0-9a-f]{64}", str(value)) for value in hashes), f"{target_name} {field} is invalid")

    corpus = documents["corpus.json"]
    samples = corpus.get("samples")
    require(isinstance(samples, list) and len(samples) >= 500, "corpus sample records are missing")
    require(integer(corpus.get("pe64_samples", -1), "PE64 sample count") == len(samples), "not every corpus sample was usable")
    require(integer(corpus.get("unique_content_hashes", -1), "unique corpus count") == len(samples), "corpus contains duplicate content")
    require(integer(corpus.get("crashes", -1), "corpus crash count") == 0 and integer(corpus.get("failures", -1), "corpus failure count") == 0, "corpus analysis had crashes/failures")
    require(number(corpus.get("nonpacked_exact_lift_rate"), "exact lift rate") >= 0.97, "nonpacked exact-lift rate is below 97%")
    for flag in ("deterministic", "packed_samples_incomplete", "attested_adversarial_incomplete", "accounting_consistent", "opaque_families_ranked"):
        require(corpus.get(flag) is True, f"corpus gate failed: {flag}")
    require(corpus.get("private_paths_recorded") is False, "corpus report leaks private paths")
    require(re.fullmatch(r"[0-9a-f]{64}", str(corpus.get("source_manifest_sha256", ""))) is not None, "corpus category attestation manifest is missing")
    category_counts = corpus.get("category_counts", {})
    for category in REQUIRED_CORPUS_CATEGORIES:
        require(integer(category_counts.get(category, -1), f"corpus category {category}") > 0, f"corpus lacks category: {category}")
    hashes = [sample.get("sha256") for sample in samples if isinstance(sample, dict)]
    require(len(hashes) == len(set(hashes)) == len(samples) and all(re.fullmatch(r"[0-9a-f]{64}", str(value)) for value in hashes), "corpus sample hashes are missing or duplicated")
    require(all(not sample.get("failed") and (not sample.get("packed") or sample.get("incomplete")) for sample in samples), "corpus contains failed or confidently complete packed samples")
    require(all(
        not ({"packed", "obfuscated"} & set(sample.get("categories", []))) or sample.get("incomplete") is True
        for sample in samples
    ), "attested packed/obfuscated sample was reported complete")
    require(all(
        integer(sample.get("exact", -1), "sample exact count")
        + integer(sample.get("opaque", -1), "sample opaque count")
        + integer(sample.get("failed_instructions", -1), "sample failed count")
        == integer(sample.get("instructions", -1), "sample instruction count")
        for sample in samples
    ), "corpus sample instruction accounting is inconsistent")
    computed_categories = {
        category: sum(category in sample.get("categories", []) for sample in samples)
        for category in REQUIRED_CORPUS_CATEGORIES
    }
    require(all(computed_categories[category] == category_counts[category] for category in REQUIRED_CORPUS_CATEGORIES), "corpus category attestations do not match samples")

    coverage = documents["coverage.json"]
    require(coverage.get("all_subsystems_passed") is True, "one or more critical coverage subsystems failed")
    line_threshold = number(coverage.get("line_threshold"), "coverage line threshold")
    branch_threshold = number(coverage.get("branch_threshold"), "coverage branch threshold")
    require(COVERAGE_LINE_MIN <= line_threshold <= 100, "coverage line threshold is out of range")
    require(COVERAGE_BRANCH_MIN <= branch_threshold <= 100, "coverage branch threshold is out of range")
    subsystems = coverage.get("subsystems", {})
    require(set(subsystems) == {"ir-core", "cfg", "symbolic"}, "coverage subsystem set mismatch")
    for name, record in subsystems.items():
        require(record.get("passed") is True and record.get("missing_files") == [], f"{name} coverage is incomplete")
        require(line_threshold <= number(record.get("line_percent"), f"{name} line coverage") <= 100,
                f"{name} line coverage is outside [{line_threshold}, 100]")
        require(branch_threshold <= number(record.get("branch_percent"), f"{name} branch coverage") <= 100,
                f"{name} branch coverage is outside [{branch_threshold}, 100]")

    perf = documents["performance.json"]
    require(integer(perf.get("repetitions", -1), "performance repetitions") >= 3, "performance qualification needs at least three repetitions")
    require(perf.get("benchmark_profile", {}).get("symbolic_states") == 2000, "performance benchmark profile is invalid")
    require(perf.get("host_matches_baseline") is True and perf.get("artifacts_match_baseline") is True, "performance host/artifacts do not match baseline")
    require(re.fullmatch(r"[0-9a-f]{64}", str(perf.get("host_fingerprint", ""))) is not None, "performance host fingerprint is invalid")
    artifact_hashes = perf.get("artifact_hashes", {})
    require(set(artifact_hashes) == {"xair", "sym_benchmark", "fixture", "baseline"} and all(re.fullmatch(r"[0-9a-f]{64}", str(value)) for value in artifact_hashes.values()), "performance artifact hashes are invalid")
    for key, maximum, message in (
        ("graph_10mib_seconds", 1.0, "graph-only benchmark exceeds one second"),
        ("graph_10mib_peak_mib", 150.0, "graph-only benchmark exceeds 150 MiB"),
        ("balanced_seconds", 5.0, "balanced benchmark exceeds five seconds"),
        ("balanced_peak_mib", 512.0, "balanced benchmark exceeds 512 MiB"),
        ("cached_seconds", 0.250, "cached benchmark exceeds 250 ms"),
        ("explore_2000_seconds", 10.0, "2,000-state exploration exceeds ten seconds"),
        ("explore_2000_peak_mib", 1024.0, "2,000-state exploration exceeds one GiB"),
    ):
        require(number(perf.get(key), key) <= maximum, message)
    require(perf.get("clone_without_writes_near_o1") is True and perf.get("states_processed") == 2000, "symbolic clone/exploration benchmark is invalid")
    require(perf.get("regression_within_10_percent") is True, "performance regressed by more than 10%")

    release = documents["release.json"]
    require(set(release.get("platforms", {})) == {"windows", "linux"}, "release evidence must cover Windows and Linux")
    for platform_name, record in release["platforms"].items():
        require(record.get("source_commits") == manifest["source_commits"], f"{platform_name} release source commits do not match manifest")
        require(number(record.get("stripped_binary_mib"), f"{platform_name} binary size") <= 75.0, f"{platform_name} stripped binary exceeds 75 MiB")
        for flag in ("license_audit_passed", "sbom_valid", "sbom_provenance_matches", "normalized_build_hashes_match", "symbols_reproducible", "dependency_inspection_available", "static_dependencies", "version_valid", "build_metadata_valid"):
            require(record.get(flag) is True, f"{platform_name} release gate failed: {flag}")
        require(record.get("unexpected_runtime_dependencies") == [], f"{platform_name} has unexpected runtime dependencies")
    windows_release = release["platforms"]["windows"]
    linux_release = release["platforms"]["linux"]
    require(windows_release.get("static_msvc_runtime") is True, "Windows release does not use the static CRT")
    require(windows_release.get("symbols_format") == "coff-codeview-archive", "Windows separate-symbol format is invalid")
    require(windows_release.get("symbol_archive_valid") is True, "Windows CodeView archive validation failed")
    require(windows_release.get("symbol_object_count") == 34, "Windows CodeView archive must contain exactly 34 objects")
    require(linux_release.get("symbols_format") == "gnu-debug-file", "Linux separate-symbol format is invalid")
    require(linux_release.get("symbol_archive_valid") is None, "Linux release must not claim COFF archive validation")
    require(linux_release.get("symbol_object_count") is None, "Linux release must not claim a COFF object count")

    stop_ship = documents["stop-ship.json"]
    assertions = stop_ship.get("assertions")
    require(isinstance(assertions, dict) and set(assertions) == set(REQUIRED_STOP_SHIP), "stop-ship assertion set mismatch")
    canonical_references = expected_stop_ship_references()
    for key in REQUIRED_STOP_SHIP:
        references = assertions[key]
        require(isinstance(references, list) and references, f"stop-ship gate has no evidence: {key}")
        require(references == canonical_references[key], f"stop-ship gate uses noncanonical evidence: {key}")
        for reference in references:
            require(isinstance(reference, dict) and set(reference) == {"file", "pointer", "equals"}, f"invalid stop-ship reference: {key}")
            file_name = reference["file"]
            require(file_name in documents and file_name != "stop-ship.json", f"stop-ship gate references invalid evidence: {key}")
            require(reference["equals"] is True, f"stop-ship gate does not require success: {key}")
            actual = pointer(documents[file_name], reference["pointer"])
            require(actual is True, f"stop-ship evidence is not satisfied: {key}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", type=pathlib.Path, required=True)
    parser.add_argument("--max-age-days", type=int, default=30)
    args = parser.parse_args()
    if args.max_age_days <= 0:
        parser.error("max age must be positive")
    try:
        validate(args.results, args.max_age_days)
    except (EvidenceError, OSError) as exc:
        print(f"XA IR is not ready for AIRECE v1: {exc}", file=sys.stderr)
        return 1
    print("XA IR Ready for AIRECE v1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
