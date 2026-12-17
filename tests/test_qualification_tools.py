#!/usr/bin/env python3
"""Focused adversarial tests for qualification evidence producers."""

from __future__ import annotations

import importlib.util
import hashlib
import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import types


ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))
COMMITS = {"xair": "1" * 40, "xair_cfg": "2" * 40, "xair_sym": "3" * 40}


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write(path: pathlib.Path, value: object) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


def run(script: str, *arguments: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(TOOLS / script), *(str(value) for value in arguments)], capture_output=True, text=True, check=False)


def codeview_archive(path: pathlib.Path, names: list[str]) -> None:
    coff = struct.pack("<HHLLLHH", 0x8664, 1, 0, 0, 0, 0, 0)
    coff += b".debug$S" + b"\0" * 32
    long_names = b""
    offsets: list[int] = []
    for name in names:
        offsets.append(len(long_names))
        long_names += name.encode("utf-8") + b"\0"

    def member(name: str, body: bytes) -> bytes:
        header = (
            f"{name:<16}{0:<12}{0:<6}{0:<6}{0:<8}{len(body):<10}`\n"
        ).encode("ascii")
        assert len(header) == 60
        return header + body + (b"\n" if len(body) & 1 else b"")

    data = b"!<arch>\n" + member("//", long_names)
    for offset in offsets:
        data += member(f"/{offset}", coff)
    path.write_bytes(data)


def git_commit_all(repo: pathlib.Path, message: str) -> None:
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", message], check=True, capture_output=True)


def initialize_repo(path: pathlib.Path) -> None:
    path.mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "qualification@test.invalid"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Qualification Test"], check=True)


def build_evidence_fixture(root: pathlib.Path) -> tuple[dict[str, pathlib.Path], pathlib.Path, list[str]]:
    generator = load("generate_build_evidence")
    roots = {name: root / name for name in ("xair", "xair_cfg", "xair_sym")}
    for repo in roots.values():
        initialize_repo(repo)
    source = roots["xair"] / "tests" / "contracts.c"
    source.parent.mkdir(parents=True)
    source.write_text(
        "static void test_anchor(void) {}\nint main(void) { test_anchor(); return 0; }\n",
        encoding="utf-8",
    )
    manifest = roots["xair"] / "qualification" / "contract-tests.json"
    manifest.parent.mkdir(parents=True)
    contracts = {
        contract: [{
            "component": "xair", "source": "tests/contracts.c",
            "function": "test_anchor", "target": "xair_contract_tests",
        }]
        for contract in generator.REQUIRED_CONTRACTS
    }
    write(manifest, {"schema": 1, "contracts": contracts})
    (roots["xair_cfg"] / "tracked.txt").write_text("cfg\n", encoding="utf-8")
    (roots["xair_sym"] / "tracked.txt").write_text("sym\n", encoding="utf-8")
    for repo in roots.values():
        git_commit_all(repo, "fixture")
    evidence = root / "evidence"
    evidence.mkdir()
    arguments: list[str] = []
    for platform_name in ("linux", "windows"):
        stamp = evidence / f"strict-{platform_name}.stamp"
        stamp.write_text("strict warnings build passed\n", encoding="utf-8")
        arguments.extend(("--strict-build-stamp", f"{platform_name}={stamp}"))
        for configuration in ("Debug", "Release"):
            junit = evidence / f"{platform_name}-{configuration}.xml"
            junit.write_text('<testsuite tests="1"><testcase name="xair_contract_tests" status="run"/></testsuite>\n', encoding="utf-8")
            metadata = evidence / f"{platform_name}-{configuration}.json"
            write(metadata, {
                "schema": 1, "platform": platform_name, "configuration": configuration,
                "strict_warnings": True, "static_msvc_runtime": platform_name == "windows", "build_all": True,
            })
            arguments.extend(("--record", f"{platform_name}={configuration}={junit}"))
            arguments.extend(("--metadata", f"{platform_name}={configuration}={metadata}"))
    arguments.extend((
        "--xair-root", str(roots["xair"]), "--cfg-root", str(roots["xair_cfg"]),
        "--sym-root", str(roots["xair_sym"]), "--contract-manifest", str(manifest),
        "--output", str(evidence / "builds.json"),
    ))
    return roots, manifest, arguments


def fuzz_shard(run_id: str, executable_hash: str) -> dict[str, object]:
    return {
        "schema": 2, "generator": "xair-run-fuzz-qualification/2", "run_id": run_id,
        "source_commits": COMMITS,
        "targets": {"pe_loader": {
            "aggregate_cpu_hours": 12.0, "wall_hours": 3.0, "process_runs": 4,
            "sanitizers": ["address", "undefined"], "executable_sha256": executable_hash,
            "input_corpus_sha256": "b" * 64, "output_corpus_sha256": "c" * 64,
            "exit_codes": [0], "all_processes_exited_zero": True,
            "artifact_counts": {"crash": 0, "timeout": 0, "oom": 0, "leak": 0, "other": 0},
            "artifact_count": 0, "outstanding_reproducible_crashes": 0,
            "timeout_behavior_clean": True, "oom_behavior_clean": True,
            "timeout_seconds": 5, "rss_limit_mb": 2048, "malloc_limit_mb": 1024,
        }},
    }


def main() -> int:
    coverage_workflow = (ROOT / ".github" / "workflows" / "coverage-qualification.yml").read_text(encoding="utf-8")
    assert "-DXAIR_REPRODUCIBLE_BUILD=OFF" in coverage_workflow
    assert "-DXAIR_ENABLE_COVERAGE=ON" in coverage_workflow
    assert "-DXAIR_CFG_TEST_FAULT_INJECTION=ON" in coverage_workflow
    assert "-DCMAKE_C_FLAGS=--coverage" not in coverage_workflow
    assert 'for decoder in ON OFF' in coverage_workflow
    assert 'build-zydis-on build-zydis-off' in coverage_workflow
    assert "-E 'xair_frontend_tests|xair_native_differential_tests|xair_cfg_tests|xair_sym_tests'" in coverage_workflow
    assert "negative_hits.warn_once_per_file" in coverage_workflow
    assert "--exclude-unreachable-branches" not in coverage_workflow

    corpus = load("qualify_corpus")
    ordinary_exit = corpus.failed_record("a" * 64, ("dlls",), 1, "exit-1", 0.0)
    assert ordinary_exit["failed"] and not ordinary_exit["crashed"]
    signal_exit = corpus.failed_record("a" * 64, ("dlls",), 1, "exit--11", 0.0)
    assert signal_exit["failed"] and signal_exit["crashed"]
    access_violation = corpus.failed_record("a" * 64, ("dlls",), 1, "exit-3221225477", 0.0)
    assert access_violation["failed"] and access_violation["crashed"]

    with tempfile.TemporaryDirectory(prefix="xair-corpus-accounting-") as temporary:
        sample = pathlib.Path(temporary) / "sample.exe"
        sample.write_bytes(b"MZ")
        output = json.dumps({
            "status": "ok", "arch": "x86_64", "fingerprint": 1,
            "functions": 1, "nodes": 1, "indirect_candidates": 0,
            "analysis_incomplete": True, "packed_or_obfuscated": False,
            "semantic_coverage": {
                "exact_instructions": 2, "opaque_instructions": 1,
                "failed_instructions": 0,
            },
            "opaque_families": {"x86.opaque.vector": 1},
            "stats": {
                "instructions_decoded": 5, "call_sites": 0,
                "peak_memory_bytes": 1024,
            },
        })
        original_run = corpus.subprocess.run
        corpus.subprocess.run = lambda *args, **kwargs: types.SimpleNamespace(
            returncode=0, stdout=output, stderr="",
        )
        try:
            record = corpus.run_one(pathlib.Path("xair"), ("dlls",), sample, "b" * 64, 1.0)
        finally:
            corpus.subprocess.run = original_run
        assert not record["failed"]
        assert record["instructions"] == record["exact"] + record["opaque"] + record["failed_instructions"] == 3
        assert record["decode_attempts"] == 5
        assert record["deterministic"]

    release = load("audit_release_artifact")
    assert release.expected_runtime("kernel32.dll", "windows")
    assert not release.expected_runtime("vcruntime140.dll", "windows")
    assert release.expected_runtime("libc.so.6", "linux")
    assert not release.expected_runtime("libz3.so", "linux")
    with tempfile.TemporaryDirectory(prefix="xair-codeview-archive-") as temporary:
        archive = pathlib.Path(temporary) / "xair-symbols.lib"
        expected_objects = sorted(release.EXPECTED_WINDOWS_CODEVIEW_OBJECTS)
        codeview_archive(archive, list(reversed(expected_objects)))
        inspection = release.windows_codeview_archive(archive)
        assert inspection["valid"] and inspection["object_count"] == 34
        archive.write_bytes(archive.read_bytes().replace(b".debug$S", b".text\0\0\0", 1))
        assert not release.windows_codeview_archive(archive)["valid"]
        codeview_archive(archive, expected_objects[:-1])
        assert not release.windows_codeview_archive(archive)["valid"]
    versions = {"Zydis": "5.0.0", "Z3": "5.0.0"}
    sbom = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT", "name": "XA-IR-AIRECE-v1",
        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: xair-generate-sbom/2"]},
        "packages": [{
            "name": name, "versionInfo": versions.get(name, "1.0.0"),
            "SPDXID": release.EXPECTED_PACKAGE_METADATA[name][0], "filesAnalyzed": False,
            "licenseDeclared": release.EXPECTED_PACKAGE_METADATA[name][1],
            "licenseConcluded": release.EXPECTED_PACKAGE_METADATA[name][1],
            "checksums": [{"algorithm": "SHA256", "checksumValue": "a" * 64}],
            "externalRefs": [{"referenceCategory": "OTHER", "referenceType": "xair-vcs-commit", "referenceLocator": "b" * 40}],
        } for name in release.EXPECTED_PACKAGES],
        "relationships": [
            {"spdxElementId": source, "relationshipType": kind, "relatedSpdxElement": target}
            for source, kind, target in release.EXPECTED_RELATIONSHIPS
        ],
        "hasExtractedLicensingInfos": [{"licenseId": "LicenseRef-XAIR-Proprietary", "name": "XA IR Proprietary License", "extractedText": "Copyright. All rights reserved."}],
    }
    identity = hashlib.sha256("\n".join("a" * 64 for _ in sbom["packages"]).encode("ascii")).hexdigest()
    sbom["documentNamespace"] = f"https://xair.local/spdx/{identity}"
    assert release.valid_sbom(sbom, "5.0.0", "1.0.0", "5.0.0")
    sbom["packages"].append(dict(sbom["packages"][0]))
    assert not release.valid_sbom(sbom, "5.0.0", "1.0.0", "5.0.0")
    sbom["packages"].pop()
    sbom["relationships"].pop()
    assert not release.valid_sbom(sbom, "5.0.0", "1.0.0", "5.0.0")

    with tempfile.TemporaryDirectory(prefix="xair-qualification-tools-") as temporary:
        root = pathlib.Path(temporary)
        commits = root / "commits.json"
        write(commits, COMMITS)

        coverage_module = load("check_coverage")
        files = []
        for suffixes in coverage_module.CRITICAL_SUBSYSTEMS.values():
            for suffix in suffixes:
                files.append({"file": suffix, "lines": [{"count": 1, "branches": [{"count": 1}]}]})
        raw = root / "coverage-raw.json"
        output = root / "coverage.json"
        write(raw, {"files": files})
        result = run("check_coverage.py", "--gcovr-json", raw, "--source-commits", commits, "--output", output)
        assert result.returncode == 0, result.stderr
        files.pop()
        write(raw, {"files": files})
        result = run("check_coverage.py", "--gcovr-json", raw, "--source-commits", commits, "--output", output)
        assert result.returncode != 0

        first, second, merged = root / "first.json", root / "second.json", root / "merged.json"
        write(first, fuzz_shard("one", "a" * 64))
        write(second, fuzz_shard("two", "a" * 64))
        result = run("merge_fuzz_evidence.py", "--input", first, "--input", second, "--output", merged)
        assert result.returncode == 0, result.stderr
        assert json.loads(merged.read_text())["targets"]["pe_loader"]["aggregate_cpu_hours"] == 24.0
        write(second, fuzz_shard("two", "d" * 64))
        result = run("merge_fuzz_evidence.py", "--input", first, "--input", second, "--output", merged)
        assert result.returncode != 0

    with tempfile.TemporaryDirectory(prefix="xair-build-evidence-") as temporary:
        roots, manifest, arguments = build_evidence_fixture(pathlib.Path(temporary))
        result = run("generate_build_evidence.py", *arguments)
        assert result.returncode == 0, result.stderr
        builds = json.loads((pathlib.Path(temporary) / "evidence" / "builds.json").read_text(encoding="utf-8"))
        assert all(builds["contract_tests"].values())
        assert all(anchor["defined"] and anchor["invoked"] for anchor in builds["contract_test_anchors"])
        assert all(anchor["source_commit"] == builds["source_commits"][anchor["component"]] for anchor in builds["contract_test_anchors"])

        report = pathlib.Path(temporary) / "evidence" / "linux-Debug.xml"
        valid = report.read_text(encoding="utf-8")
        generator = load("generate_build_evidence")
        for invalid in (valid.replace('tests="1"', 'tests="2"'),
                        valid.replace('tests="1"', 'tests="1" failures="1"'),
                        valid.replace('status="run"', 'status="notrun"'),
                        valid.replace('status="run"', ''),
                        valid.replace('name="xair_contract_tests"', ''),
                        valid.replace('/></testsuite>', '><skipped/></testcase></testsuite>')):
            report.write_text(invalid, encoding="utf-8")
            try:
                generator.junit(report)
            except ValueError:
                pass
            else:
                raise AssertionError(f"accepted invalid CTest report {invalid}")
        report.write_text(valid, encoding="utf-8")
        result = run("generate_build_evidence.py", *arguments, "--record", f"linux=Debug={report}")
        assert result.returncode != 0 and "duplicate build evidence" in result.stderr

        source = roots["xair"] / "tests" / "contracts.c"
        source.write_text(
            "static void test_anchor(void) {}\n"
            "int main(void) { /* test_anchor(); is not an invocation */ return 0; }\n",
            encoding="utf-8",
        )
        git_commit_all(roots["xair"], "remove invocation")
        result = run("generate_build_evidence.py", *arguments)
        assert result.returncode != 0 and "lacks invocation" in result.stderr

        source.write_text("static void test_anchor(void) {}\nint main(void) { test_anchor(); return 0; }\n", encoding="utf-8")
        git_commit_all(roots["xair"], "restore invocation")
        document = json.loads(manifest.read_text(encoding="utf-8"))
        document["contracts"].pop(next(iter(document["contracts"])))
        write(manifest, document)
        git_commit_all(roots["xair"], "remove contract")
        result = run("generate_build_evidence.py", *arguments)
        assert result.returncode != 0 and "every required contract" in result.stderr

        manifest.write_text('{"schema":1,"contracts":{"duplicate":[],"duplicate":[]}}\n', encoding="utf-8")
        git_commit_all(roots["xair"], "duplicate key")
        result = run("generate_build_evidence.py", *arguments)
        assert result.returncode != 0 and "duplicate JSON key" in result.stderr

    with tempfile.TemporaryDirectory(prefix="xair-build-evidence-tamper-") as temporary:
        roots, _, arguments = build_evidence_fixture(pathlib.Path(temporary))
        source = roots["xair"] / "tests" / "contracts.c"
        source.write_text(source.read_text(encoding="utf-8") + "/* uncommitted */\n", encoding="utf-8")
        result = run("generate_build_evidence.py", *arguments)
        assert result.returncode != 0 and "does not match HEAD" in result.stderr

    with tempfile.TemporaryDirectory(prefix="xair-build-evidence-target-") as temporary:
        _, manifest, arguments = build_evidence_fixture(pathlib.Path(temporary))
        document = json.loads(manifest.read_text(encoding="utf-8"))
        document["contracts"][next(iter(document["contracts"]))][0]["target"] = "missing_test_target"
        write(manifest, document)
        git_commit_all(manifest.parents[1], "wrong target")
        result = run("generate_build_evidence.py", *arguments)
        assert result.returncode != 0

    with tempfile.TemporaryDirectory(prefix="xair-build-evidence-helper-") as temporary:
        roots, manifest, arguments = build_evidence_fixture(pathlib.Path(temporary))
        source = roots["xair"] / "tests" / "contracts.c"
        source.write_text(
            source.read_text(encoding="utf-8") +
            "static void helper_anchor(void) {}\nstatic void invoke_helper(void) { helper_anchor(); }\n",
            encoding="utf-8",
        )
        document = json.loads(manifest.read_text(encoding="utf-8"))
        document["contracts"][next(iter(document["contracts"]))][0]["function"] = "helper_anchor"
        write(manifest, document)
        git_commit_all(roots["xair"], "replace test with helper")
        result = run("generate_build_evidence.py", *arguments)
        assert result.returncode != 0 and "must name a test_ function" in result.stderr

    with tempfile.TemporaryDirectory(prefix="xair-manifest-cleanliness-") as temporary:
        root = pathlib.Path(temporary) / "xair"
        initialize_repo(root)
        repos = {"xair": root, "xair_cfg": root / "cfg", "xair_sym": root / "sym"}
        for name, repo in repos.items():
            repo.mkdir(exist_ok=True)
            (repo / "tracked.txt").write_bytes(name.encode())
        (repos["xair"] / ".gitignore").write_text(
            "/qualification/results/\n/qualification/build-options.json\n",
            encoding="utf-8",
        )
        git_commit_all(root, "fixture")
        sbom = load("generate_sbom")
        evidence = load("generate_build_evidence")
        digests = set()
        commits = set()
        for name, repo in repos.items():
            sha, commit = sbom.repo_digest(repo, source_root=root)
            digests.add(sha)
            commits.add(commit)
            assert evidence.committed_file(repo, repo / "tracked.txt") == ("tracked.txt", name.encode())
        assert len(digests) == 3 and len(commits) == 1
        results = repos["xair"] / "qualification" / "results"
        results.mkdir(parents=True)
        manifest_module = load("generate_qualification_manifest")
        for name in manifest_module.EVIDENCE_FILES:
            write(results / name, {})
        build_options = repos["xair"] / "qualification" / "build-options.json"
        write(build_options, {"configuration": "Release"})
        output = results / "manifest.json"
        manifest_arguments = (
            "--results", results, "--xair-root", repos["xair"],
            "--cfg-root", repos["xair_cfg"], "--sym-root", repos["xair_sym"],
            "--build-options", build_options, "--output", output,
        )
        result = run("generate_qualification_manifest.py", *manifest_arguments)
        assert result.returncode == 0, result.stderr
        (repos["xair"] / "rogue.txt").write_text("untracked\n", encoding="utf-8")
        result = run("generate_qualification_manifest.py", *manifest_arguments)
        assert result.returncode != 0 and "source tree is dirty" in result.stderr
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
