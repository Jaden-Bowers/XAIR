"""Evaluate reviewed paired examples independently of any particular model."""
from math import isfinite


def evaluate(records):
    """Compare paired rankings within each split and reject project/group leakage.

    Records have project, group (duplicate family), pair, split, label (0/1)
    and score. None means extraction failed. Labels must be provided explicitly.
    """
    splits = {}
    pairs = {}
    for row in records:
        split = row["split"]
        for field in ("project", "group"):
            if splits.setdefault((field, row[field]), split) != split:
                raise ValueError(f"{field} overlaps evaluation splits")
        pair = pairs.setdefault((split, row["project"], row["pair"]), {})
        label, score = row["label"], row["score"]
        if type(label) is not int or label not in (0, 1) or label in pair:
            raise ValueError("Expected one explicit 0 and one explicit 1 per pair")
        if score is not None and not isfinite(score):
            raise ValueError("Expected a finite score or None")
        pair[label] = score
    reports = {}
    for (split, _, _), scores in pairs.items():
        if len(scores) != 2:
            raise ValueError("Missing reviewed counterpart")
        report = reports.setdefault(split, dict(pairs=0, extracted=0, ranked=0, ties=0))
        report["pairs"] += 1
        if None not in scores.values():
            report["extracted"] += 1
            report["ranked"] += int(scores[1] > scores[0])
            report["ties"] += int(scores[1] == scores[0])
    return reports
