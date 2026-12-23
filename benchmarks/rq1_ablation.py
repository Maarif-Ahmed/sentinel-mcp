"""RQ1: does route context improve ranking? Same ranker, context on vs off.

Reported per slice of the combined ground truth, because the answer differs
by slice and the smallest slice is the weakest evidence.

    python -m benchmarks.rq1_ablation
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from benchmarks.evaluate import (
    _DEFAULT_GT, auc_roc, discover_scans, load_scan_indexes,
    rule_based_scores_computed,
)

REAL = ["express-clean", "fastapi-vulnerable", "flask-vulnerable", "juice-shop", "nodegoat"]
SLICES = {
    "Flask target only": ["flask-vulnerable"],
    "Five real applications": REAL,
    "Plus OWASP Benchmark": None,  # everything
}


def main() -> None:
    gt = Path(_DEFAULT_GT).parent / "combined_ground_truth.json"
    records = [r for r in json.loads(gt.read_text(encoding="utf-8"))
               if r["consensus_label"] in ("tp", "fp")]
    index = load_scan_indexes(discover_scans(Path(_DEFAULT_GT).parent))
    print(f"{'slice':<26}{'n':>6}{'neg':>6}{'AUC ctx':>10}{'AUC none':>10}")
    for name, sources in SLICES.items():
        rows = [r for r in records if sources is None or r.get("source_app") in sources]
        y = np.array([1 if r["consensus_label"] == "tp" else 0 for r in rows])
        with_c = auc_roc(rule_based_scores_computed(rows, index, True), y)
        without = auc_roc(rule_based_scores_computed(rows, index, False), y)
        print(f"{name:<26}{len(rows):>6}{int((y == 0).sum()):>6}{with_c:>10.3f}{without:>10.3f}")


if __name__ == "__main__":
    main()
