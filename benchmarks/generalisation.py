"""
benchmarks/generalisation.py — does the ranker transfer off the benchmark?

Cross-validation on the combined dataset reports a high AUC, but 77% of its
rows come from a generated suite in which each category has both a fixed CWE
and a fixed true-rate. A model can score well there by learning which
generator produced a case, which would transfer to nothing.

This holds out by SOURCE rather than at random: train on the synthetic
benchmark, evaluate on the real applications, and the reverse. In-domain
cross-validation is reported alongside, because the gap between the two is
the actual answer.

Usage:
    python -m benchmarks.generalisation
    python -m benchmarks.generalisation --synthetic owasp-benchmark
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np

_ROOT = Path(__file__).resolve().parent
_SRC = _ROOT.parent / "src"
for path in (str(_SRC), str(_ROOT.parent)):
    if path not in sys.path:
        sys.path.insert(0, path)

from benchmarks.evaluate import (  # noqa: E402
    auc_roc,
    build_feature_matrix,
    discover_scans,
    load_scan_indexes,
    precision_at_k,
    severity_only_scores,
    train_lr,
    train_rf,
)
from sentinel.ml.features import FEATURE_NAMES  # noqa: E402


def split_by_source(
    records: list[dict], synthetic: str, test_sources: list[str] | None = None
):
    train = [r for r in records if r.get("source_app") == synthetic]
    test = [
        r for r in records
        if r.get("source_app") != synthetic
        and (not test_sources or r.get("source_app") in test_sources)
    ]
    return train, test


def corroboration_scores(records: list[dict], scan_index: dict) -> np.ndarray:
    """Score by how many scanners agreed, severity breaking ties.

    A baseline with no training at all: if it matches or beats the learned
    models off the benchmark, the learned models added nothing transferable.
    """
    from sentinel.ranker import _SEVERITY_SCORE

    scores = []
    for r in records:
        row = (
            scan_index.get(f"{r['canonical_id']}|{r.get('rule_id', '')}")
            or scan_index.get(r["canonical_id"], {})
        )
        finding = row.get("finding", {})
        agreed = len(finding.get("corroborated_by", []) or [])
        scores.append(agreed + _SEVERITY_SCORE.get(r["severity"], 0) / 10.0)
    return np.array(scores, dtype=float)


def describe(name: str, records: list[dict]) -> None:
    tp = sum(1 for r in records if r["consensus_label"] == "tp")
    fp = len(records) - tp
    base = max(tp, fp) / len(records) if records else float("nan")
    sources = sorted({r.get("source_app", "?") for r in records})
    print(f"  {name:<12} {len(records):>4} rows  tp={tp:<4} fp={fp:<4} base={base:.3f}")
    print(f"               sources: {', '.join(sources)}")


def evaluate_transfer(
    label: str,
    factory,
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_test: np.ndarray,
    y_test: np.ndarray,
    ids_test: list[str],
) -> None:
    model = factory(x_train, y_train)
    scores = model.predict_proba(x_test)[:, 1]
    auc = auc_roc(scores, y_test)
    p5 = precision_at_k(scores, y_test, 5, tiebreak=ids_test)
    print(f"     {label:<22} AUC={auc:.4f}   P@5={p5:.3f}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Source-held-out generalisation test")
    parser.add_argument(
        "--gt", default=str(_ROOT / "results" / "combined_ground_truth.json")
    )
    parser.add_argument("--synthetic", default="owasp-benchmark")
    parser.add_argument(
        "--test-sources", nargs="+", default=None,
        help="Restrict the real-application side to these sources, e.g. "
             "flask-vulnerable fastapi-vulnerable (the Python targets, the only "
             "ones where two scanners overlap).",
    )
    args = parser.parse_args()

    records = [
        r for r in json.loads(Path(args.gt).read_text(encoding="utf-8"))
        if r["consensus_label"] in ("tp", "fp")
    ]
    synthetic, real = split_by_source(records, args.synthetic, args.test_sources)
    if not synthetic or not real:
        print("[ERROR] one side of the split is empty", file=sys.stderr)
        sys.exit(1)

    scan_index = load_scan_indexes(discover_scans(_ROOT / "results"))

    print()
    print("  SPLIT")
    describe("synthetic", synthetic)
    describe("real", real)
    print()

    x_syn, y_syn = build_feature_matrix(synthetic, scan_index)
    x_real, y_real = build_feature_matrix(real, scan_index)
    ids_syn = [r["canonical_id"] for r in synthetic]
    ids_real = [r["canonical_id"] for r in real]

    print("  TRAIN synthetic  ->  TEST real applications")
    print(f"     {'severity-only':<22} AUC={auc_roc(severity_only_scores(real), y_real):.4f}"
          f"   P@5={precision_at_k(severity_only_scores(real), y_real, 5, tiebreak=ids_real):.3f}")
    corro_real = corroboration_scores(real, scan_index)
    n_corro = int(np.sum(corro_real >= 1.0))
    print(f"     {'corroboration only':<22} AUC={auc_roc(corro_real, y_real):.4f}"
          f"   P@5={precision_at_k(corro_real, y_real, 5, tiebreak=ids_real):.3f}"
          f"   ({n_corro} of {len(real)} rows are corroborated)")
    evaluate_transfer("LR", train_lr, x_syn, y_syn, x_real, y_real, ids_real)
    evaluate_transfer("RF", train_rf, x_syn, y_syn, x_real, y_real, ids_real)
    print()

    print("  TRAIN real applications  ->  TEST synthetic")
    print(f"     {'severity-only':<22} AUC={auc_roc(severity_only_scores(synthetic), y_syn):.4f}")
    evaluate_transfer("LR", train_lr, x_real, y_real, x_syn, y_syn, ids_syn)
    evaluate_transfer("RF", train_rf, x_real, y_real, x_syn, y_syn, ids_syn)
    print()

    print("  IN-DOMAIN reference (fit and score the same rows — optimistic)")
    for label, factory, x, y in (
        ("LR on synthetic", train_lr, x_syn, y_syn),
        ("RF on synthetic", train_rf, x_syn, y_syn),
    ):
        model = factory(x, y)
        auc = auc_roc(model.predict_proba(x)[:, 1], y)
        print(f"     {label:<22} AUC={auc:.4f}")
    print()

    # Which features actually carry the synthetic signal?
    rf = train_rf(x_syn, y_syn).named_steps["rf"]
    pairs = sorted(zip(FEATURE_NAMES, rf.feature_importances_), key=lambda p: -p[1])
    print("  RF importances when trained on synthetic only:")
    for name, importance in pairs[:6]:
        print(f"     {name:<22} {importance:.4f}")


if __name__ == "__main__":
    main()
