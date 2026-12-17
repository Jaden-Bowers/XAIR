"""Check the dump's coverage accounting against its individual CFG edges."""
from collections import Counter
import json
import subprocess
import sys


def check_coverage(report):
    groups = {"indirect_call": Counter(), "indirect_jump": Counter()}
    for resolution in report["indirect_resolutions"]:
        edge = report["cfg_edges"][resolution["edge"]]
        counts = groups[edge["kind"]]
        if resolution["candidates"]:
            counts["with_candidates"] += 1
        elif resolution["abstract"]["kind"] == "external":
            counts["external"] += 1
        else:
            counts["unknown"] += 1
        counts["truncated"] += int(resolution["truncated"])
        counts["partial"] += int(resolution["open_target_set"])

    calls, jumps = groups["indirect_call"], groups["indirect_jump"]
    total = calls + jumps
    for group, expected in (("calls", calls), ("jumps", jumps), ("total", total)):
        actual = report["indirect_coverage"][group]
        for key in ("external", "unknown", "with_candidates", "partial", "truncated"):
            if actual[key] != expected[key]:
                raise AssertionError(f"{group}.{key} counted {actual[key]}, expected {expected[key]}")

    # The legacy metrics deliberately treat external imports differently.
    if report["indirects"] != len(report["indirect_resolutions"]):
        raise AssertionError("inconsistent indirect resolution count")
    if report["resolved_indirects"] != total["with_candidates"] + total["external"]:
        raise AssertionError("resolved count must include identified imports")
    if report["completeness"]["unresolved_indirects"] != total["unknown"] + total["external"] + total["partial"]:
        raise AssertionError("strict completeness must retain all sites lacking candidates")


if __name__ == "__main__":
    executable = sys.argv[1]
    check_coverage(json.loads(subprocess.check_output([executable, "--json", executable])))
