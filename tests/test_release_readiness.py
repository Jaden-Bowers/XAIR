#!/usr/bin/env python3
"""Adversarial regression tests for the source-bound readiness validator."""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
import pathlib
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("readiness", ROOT / "tools" / "check_release_readiness.py")
assert SPEC is not None and SPEC.loader is not None
READINESS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(READINESS)
COMMITS = {"xair": "1" * 40, "xair_cfg": "2" * 40, "xair_sym": "3" * 40}
NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def write(path: pathlib.Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def base(generator: str) -> dict[str, object]:
    return {"schema": 2, "generator": generator, "generated_at": NOW, "source_commits": COMMITS}


def complete_evidence(root: pathlib.Path) -> None:
    assertions = {key: True for key in READINESS.REQUIRED_STOP_SHIP if key not in {"static_dependencies", "opaque_evidence_labeled"}}
    contract_sources, contract_manifest_hash = READINESS.canonical_contract_sources()
    target_names = sorted({
        anchor["target"] for anchors in contract_sources.values() for anchor in anchors
    })
    contract_anchors = [{
        "contract": contract,
        **anchor,
        "source_commit": COMMITS[anchor["component"]],
        "source_sha256": hashlib.sha256(f"{anchor['component']}:{anchor['source']}".encode()).hexdigest(),
        "defined": True,
        "invoked": True,
    } for contract, anchors in contract_sources.items() for anchor in anchors]
    contract_anchors.sort(key=lambda item: (item["contract"], item["component"], item["source"], item["function"], item["target"]))
    builds = base("xair-build-qualification/2") | {
        "platforms": {
            name: {
                **{config: {
                    "ctest_passed": True, "tests": len(target_names), "test_names": target_names,
                    "junit_sha256": "a" * 64, "build_metadata_sha256": "b" * 64,
                    "build_metadata": {"schema": 1, "build_all": True, "platform": name,
                                       "configuration": config, "strict_warnings": True,
                                       "static_msvc_runtime": name == "windows"},
                } for config in ("Debug", "Release")},
                "strict_build_stamp_sha256": hashlib.sha256(b"strict warnings build passed\n").hexdigest(),
                "strict_warnings_passed": True,
            }
            for name in ("windows", "linux")
        },
        "contract_tests": assertions,
        "contract_manifest_schema": 1,
        "contract_manifest_commit": COMMITS["xair"],
        "contract_manifest_sha256": contract_manifest_hash,
        "contract_test_sources": contract_sources,
        "contract_test_anchors": contract_anchors,
    }
    write(root / "builds.json", builds)
    target = {
        "aggregate_cpu_hours": 24.0, "sanitizers": ["address", "undefined"],
        "all_processes_exited_zero": True, "timeout_behavior_clean": True,
        "oom_behavior_clean": True, "outstanding_reproducible_crashes": 0,
        "artifact_counts": {"crash": 0, "timeout": 0, "oom": 0, "leak": 0, "other": 0},
        "artifact_count": 0,
        "executable_sha256": "a" * 64, "process_runs": 8, "shards": 2,
        "input_corpus_sha256": ["b" * 64, "b" * 64],
        "output_corpus_sha256": ["c" * 64, "d" * 64],
    }
    fuzz = base("xair-merge-fuzz-evidence/2") | {"errors": [], "targets": {name: dict(target) for name in ("pe_loader", "elf_loader", "zydis_boundary", "cfg_builder", "ir_deserializer", "ir_verifier", "canonicalizer", "snapshot_loader", "expression_builder")}}
    write(root / "fuzz.json", fuzz)
    samples = [{
        "sha256": f"{index:064x}", "failed": False, "packed": index == 0, "incomplete": index == 0,
        "exact": 1, "opaque": 0, "failed_instructions": 0, "instructions": 1,
        "categories": list(READINESS.REQUIRED_CORPUS_CATEGORIES) if index == 0 else [],
    } for index in range(500)]
    corpus = base("xair-qualify-corpus/2") | {
        "samples": samples, "pe64_samples": 500, "unique_content_hashes": 500,
        "crashes": 0, "failures": 0, "nonpacked_exact_lift_rate": 0.97,
        "deterministic": True, "packed_samples_incomplete": True,
        "attested_adversarial_incomplete": True,
        "accounting_consistent": True, "opaque_families_ranked": True,
        "private_paths_recorded": False,
        "source_manifest_sha256": "e" * 64,
        "category_counts": {category: 1 for category in READINESS.REQUIRED_CORPUS_CATEGORIES},
    }
    write(root / "corpus.json", corpus)
    coverage = base("xair-check-coverage/2") | {
        "all_subsystems_passed": True,
        "line_threshold": 85.0,
        "branch_threshold": 70.0,
        "subsystems": {name: {"passed": True, "missing_files": [], "line_percent": 85.0, "branch_percent": 70.0} for name in ("ir-core", "cfg", "symbolic")},
    }
    write(root / "coverage.json", coverage)
    performance = base("xair-run-performance-qualification/2") | {
        "repetitions": 3, "host_matches_baseline": True, "artifacts_match_baseline": True,
        "benchmark_profile": {"symbolic_states": 2000},
        "host_fingerprint": "f" * 64,
        "artifact_hashes": {"xair": "a" * 64, "sym_benchmark": "b" * 64, "fixture": "c" * 64, "baseline": "d" * 64},
        "graph_10mib_seconds": 1.0, "graph_10mib_peak_mib": 150.0,
        "balanced_seconds": 5.0, "balanced_peak_mib": 512.0, "cached_seconds": 0.25,
        "clone_without_writes_near_o1": True, "states_processed": 2000,
        "explore_2000_seconds": 10.0, "explore_2000_peak_mib": 1024.0,
        "regression_within_10_percent": True,
    }
    write(root / "performance.json", performance)
    release_platform = {
        "source_commits": COMMITS,
        "stripped_binary_mib": 75.0, "license_audit_passed": True, "sbom_valid": True,
        "sbom_provenance_matches": True,
        "normalized_build_hashes_match": True, "symbols_reproducible": True,
        "dependency_inspection_available": True, "static_dependencies": True,
        "version_valid": True, "unexpected_runtime_dependencies": [],
        "build_metadata_valid": True,
    }
    release = base("xair-merge-release-evidence/2") | {"platforms": {
        "windows": dict(
            release_platform, static_msvc_runtime=True,
            symbols_format="coff-codeview-archive", symbol_archive_valid=True,
            symbol_object_count=34,
        ),
        "linux": dict(
            release_platform, static_msvc_runtime=None,
            symbols_format="gnu-debug-file", symbol_archive_valid=None,
            symbol_object_count=None,
        ),
    }}
    write(root / "release.json", release)
    references = {key: [{"file": "builds.json", "pointer": f"/contract_tests/{key}", "equals": True}] for key in assertions}
    references["static_dependencies"] = [
        {"file": "release.json", "pointer": "/platforms/windows/static_dependencies", "equals": True},
        {"file": "release.json", "pointer": "/platforms/linux/static_dependencies", "equals": True},
        {"file": "release.json", "pointer": "/platforms/windows/static_msvc_runtime", "equals": True},
    ]
    references["opaque_evidence_labeled"] = [
        {"file": "corpus.json", "pointer": "/packed_samples_incomplete", "equals": True},
        {"file": "corpus.json", "pointer": "/accounting_consistent", "equals": True},
    ]
    write(root / "stop-ship.json", base("xair-generate-stop-ship-evidence/2") | {"assertions": references})
    manifest(root)


def manifest(root: pathlib.Path, generated_at: str = NOW) -> None:
    files = {}
    for name, (schema, generator) in READINESS.EXPECTED.items():
        path = root / name
        files[name] = {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "bytes": path.stat().st_size, "schema": schema, "generator": generator}
    options = {"configuration": "Release", "strict": True}
    option_bytes = json.dumps(options, sort_keys=True, separators=(",", ":")).encode()
    host = {"machine": "test"}
    host_bytes = json.dumps(host, sort_keys=True, separators=(",", ":")).encode()
    identity = hashlib.sha256(json.dumps({"source_commits": COMMITS, "build_options": options, "files": files}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    write(root / "manifest.json", {
        "schema": 2, "generator": "xair-generate-qualification-manifest/2",
        "generated_at": generated_at, "qualification_id": identity,
        "source_commits": COMMITS, "host": host, "host_fingerprint": hashlib.sha256(host_bytes).hexdigest(),
        "build_options": options, "build_options_sha256": hashlib.sha256(option_bytes).hexdigest(), "files": files,
    })


def expect_failure(root: pathlib.Path, contains: str) -> None:
    try:
        READINESS.validate(root)
    except READINESS.EvidenceError as exc:
        assert contains in str(exc), (contains, str(exc))
    else:
        raise AssertionError(f"readiness accepted invalid evidence: {contains}")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="xair-readiness-") as temporary:
        root = pathlib.Path(temporary)
        complete_evidence(root)
        READINESS.validate(root)

        original_contract_manifest = READINESS.CONTRACT_MANIFEST_PATH
        helper_manifest = root / "helper-contract-tests.json"
        helper_document = json.loads(original_contract_manifest.read_text(encoding="utf-8"))
        first_contract = next(iter(helper_document["contracts"]))
        helper_document["contracts"][first_contract][0]["function"] = "generic_helper"
        write(helper_manifest, helper_document)
        READINESS.CONTRACT_MANIFEST_PATH = helper_manifest
        try:
            try:
                READINESS.canonical_contract_sources()
            except READINESS.EvidenceError as exc:
                assert "not a test function" in str(exc)
            else:
                raise AssertionError("readiness accepted a generic helper as a contract test")
        finally:
            READINESS.CONTRACT_MANIFEST_PATH = original_contract_manifest

        for field in ("junit_sha256", "build_metadata_sha256", "strict_build_stamp_sha256"):
            builds = json.loads((root / "builds.json").read_text())
            linux = builds["platforms"]["linux"]
            if field == "strict_build_stamp_sha256":
                linux[field] = hashlib.sha256(b"build failed\n").hexdigest()
            else:
                del linux["Release"][field]
            write(root / "builds.json", builds)
            manifest(root)
            expect_failure(root, "strict build stamp" if field == "strict_build_stamp_sha256" else field)
            complete_evidence(root)

        coverage = json.loads((root / "coverage.json").read_text())
        coverage["subsystems"]["cfg"]["branch_percent"] = 69.999
        write(root / "coverage.json", coverage)
        expect_failure(root, "hash does not match")
        manifest(root)
        expect_failure(root, "cfg branch coverage")

        for metric in ("line", "branch"):
            complete_evidence(root)
            coverage = json.loads((root / "coverage.json").read_text())
            coverage["subsystems"]["cfg"][metric + "_percent"] = 100.01
            write(root / "coverage.json", coverage)
            manifest(root)
            expect_failure(root, f"cfg {metric} coverage")
            coverage["subsystems"]["cfg"][metric + "_percent"] = 90.0
            coverage[metric + "_threshold"] = 95.0
            write(root / "coverage.json", coverage)
            manifest(root)
            expect_failure(root, f"{metric} coverage")

        complete_evidence(root)
        coverage = json.loads((root / "coverage.json").read_text())
        coverage["branch_threshold"] = 69.999
        write(root / "coverage.json", coverage)
        manifest(root)
        expect_failure(root, "coverage branch threshold")

        complete_evidence(root)
        fuzz = json.loads((root / "fuzz.json").read_text())
        fuzz["targets"]["pe_loader"]["sanitizers"] = ["address"]
        write(root / "fuzz.json", fuzz)
        manifest(root)
        expect_failure(root, "ASan/UBSan")

        complete_evidence(root)
        fuzz = json.loads((root / "fuzz.json").read_text())
        fuzz["targets"]["pe_loader"]["artifact_counts"]["other"] = 1
        write(root / "fuzz.json", fuzz)
        manifest(root)
        expect_failure(root, "artifact")

        complete_evidence(root)
        stop = json.loads((root / "stop-ship.json").read_text())
        stop["assertions"]["calls_first_class"] = [{"file": "stop-ship.json", "pointer": "/assertions", "equals": {}}]
        write(root / "stop-ship.json", stop)
        manifest(root)
        expect_failure(root, "noncanonical evidence")

        complete_evidence(root)
        builds = json.loads((root / "builds.json").read_text())
        builds["contract_tests"]["calls_first_class"] = False
        write(root / "builds.json", builds)
        stop = json.loads((root / "stop-ship.json").read_text())
        stop["assertions"]["calls_first_class"][0]["equals"] = False
        write(root / "stop-ship.json", stop)
        manifest(root)
        expect_failure(root, "contract tests failed")

        complete_evidence(root)
        builds = json.loads((root / "builds.json").read_text())
        builds["contract_manifest_sha256"] = "0" * 64
        write(root / "builds.json", builds)
        manifest(root)
        expect_failure(root, "manifest hash mismatch")

        complete_evidence(root)
        builds = json.loads((root / "builds.json").read_text())
        builds["contract_manifest_commit"] = "0" * 40
        write(root / "builds.json", builds)
        manifest(root)
        expect_failure(root, "manifest commit mismatch")

        complete_evidence(root)
        builds = json.loads((root / "builds.json").read_text())
        builds["contract_test_anchors"][0]["invoked"] = False
        write(root / "builds.json", builds)
        manifest(root)
        expect_failure(root, "not defined and invoked")

        complete_evidence(root)
        builds = json.loads((root / "builds.json").read_text())
        builds["contract_test_anchors"].append(dict(builds["contract_test_anchors"][0]))
        write(root / "builds.json", builds)
        manifest(root)
        expect_failure(root, "duplicate contract anchor")

        complete_evidence(root)
        builds = json.loads((root / "builds.json").read_text())
        missing_target = builds["contract_test_anchors"][0]["target"]
        builds["platforms"]["linux"]["Release"]["test_names"].remove(missing_target)
        builds["platforms"]["linux"]["Release"]["tests"] -= 1
        write(root / "builds.json", builds)
        manifest(root)
        expect_failure(root, "did not pass every canonical build")

        for field, forged_value, expected_message in (
            ("symbols_format", "native-pdb", "separate-symbol format"),
            ("symbol_archive_valid", False, "archive validation failed"),
            ("symbol_object_count", 33, "exactly 34 objects"),
        ):
            complete_evidence(root)
            release = json.loads((root / "release.json").read_text())
            release["platforms"]["windows"][field] = forged_value
            release["platforms"]["windows"]["symbols_reproducible"] = True
            write(root / "release.json", release)
            manifest(root)
            expect_failure(root, expected_message)

            complete_evidence(root)
            release = json.loads((root / "release.json").read_text())
            release["platforms"]["windows"].pop(field)
            release["platforms"]["windows"]["symbols_reproducible"] = True
            write(root / "release.json", release)
            manifest(root)
            expect_failure(root, expected_message)

        complete_evidence(root)
        corpus = json.loads((root / "corpus.json").read_text())
        corpus["samples"][1]["sha256"] = corpus["samples"][0]["sha256"]
        write(root / "corpus.json", corpus)
        manifest(root)
        expect_failure(root, "duplicated")

        complete_evidence(root)
        stale = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=31)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        manifest(root, stale)
        expect_failure(root, "stale")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
