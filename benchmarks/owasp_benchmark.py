"""
benchmarks/owasp_benchmark.py — ground truth from the OWASP Benchmark suite.

The other targets are labelled by annotators, so their ground truth records
who labelled it and how far the annotators agreed. This suite ships its own
labels: `expectedresults-0.1.csv` states, per generated test case, whether
the construct is a real vulnerability. No annotation is involved and Cohen's
κ does not apply, so the provenance is recorded as `benchmark_labels`.

That independence is what makes recall measurable. Every other dataset here
contains only findings a scanner reported, so a vulnerability no scanner saw
leaves no row and cannot be counted as missed. Here the true cases are known
up front, so the ones that produced no finding are exactly the false
negatives.

Caveat worth carrying into any result: the cases are generated, not real.
A rule's precision on this suite reflects how the suite was built. Bandit's
B311 flags every weak-randomness case correctly here, while `random.random()`
used for scheduling jitter in real code is a false positive.

Usage:
    python -m benchmarks.owasp_benchmark \
        --labels "C:/path/to/expectedresults-0.1.csv" \
        --scan benchmarks/results/owasp-benchmark/scan_results.json
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import re
import sys
from pathlib import Path

_CASE_RE = re.compile(r"(BenchmarkTest\d{5})")
_ROOT = Path(__file__).resolve().parent


def load_labels(path: Path) -> dict[str, tuple[str, bool, str]]:
    """test case name -> (category, is_real_vulnerability, cwe)."""
    labels: dict[str, tuple[str, bool, str]] = {}
    with path.open(encoding="utf-8") as handle:
        reader = csv.reader(handle, skipinitialspace=True)
        next(reader, None)  # header is a '#' comment line, not column names
        for row in reader:
            if len(row) >= 4 and row[0].strip():
                labels[row[0].strip()] = (
                    row[1].strip(),
                    row[2].strip().lower() == "true",
                    row[3].strip(),
                )
    return labels


def case_of(file_path: str) -> str | None:
    match = _CASE_RE.search(file_path.replace("\\", "/"))
    return match.group(1) if match else None


def build(labels_path: Path, scan_path: Path, out_path: Path) -> dict:
    labels = load_labels(labels_path)
    payload = json.loads(scan_path.read_text(encoding="utf-8"))
    rows = payload.get("findings", payload)

    ground_truth: list[dict] = []
    unmatched = 0
    flagged_cases: set[str] = set()

    for row in rows:
        finding = row.get("finding", {})
        context = row.get("context", {})
        risk = row.get("risk", {})

        case = case_of(finding.get("file_path", ""))
        if case is None or case not in labels:
            unmatched += 1
            continue

        category, is_true, cwe = labels[case]
        flagged_cases.add(case)
        ground_truth.append({
            "canonical_id":    finding.get("canonical_id", ""),
            "scanner":         finding.get("scanner", ""),
            "rule_id":         finding.get("rule_id", ""),
            "cwe_id":          finding.get("cwe_id") or (f"CWE-{cwe}" if cwe else ""),
            "file_path":       finding.get("file_path", ""),
            "line_start":      finding.get("line_start", 1),
            "severity":        finding.get("severity", "low"),
            "ranked_severity": risk.get("ranked_severity", "low"),
            "score":           float(risk.get("score", 0.0)),
            "route_path":      context.get("route_path") or "",
            "consensus_label": "tp" if is_true else "fp",
            "annotation_mode": "benchmark_labels",
            "annotated_by":    "owasp-benchmark-python-0.1",
            "benchmark_case":  case,
            "benchmark_category": category,
        })

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(ground_truth, indent=2), encoding="utf-8")

    # Recall: true cases that produced no finding at all are false negatives.
    true_cases = {c for c, (_cat, is_true, _cwe) in labels.items() if is_true}
    detected = true_cases & flagged_cases
    missed = true_cases - flagged_cases

    return {
        "rows": len(ground_truth),
        "tp": sum(1 for r in ground_truth if r["consensus_label"] == "tp"),
        "fp": sum(1 for r in ground_truth if r["consensus_label"] == "fp"),
        "unmatched_findings": unmatched,
        "cases_total": len(labels),
        "cases_flagged": len(flagged_cases),
        "true_cases": len(true_cases),
        "detected": len(detected),
        "missed": len(missed),
        "missed_by_category": collections.Counter(
            labels[c][0] for c in missed
        ).most_common(8),
        "out_path": str(out_path),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Ground truth from OWASP Benchmark")
    parser.add_argument("--labels", required=True, help="expectedresults-*.csv")
    parser.add_argument(
        "--scan",
        default=str(_ROOT / "results" / "owasp-benchmark" / "scan_results.json"),
    )
    parser.add_argument(
        "--out",
        default=str(_ROOT / "results" / "owasp-benchmark" / "ground_truth.json"),
    )
    args = parser.parse_args()

    labels_path, scan_path = Path(args.labels), Path(args.scan)
    for path in (labels_path, scan_path):
        if not path.exists():
            print(f"[ERROR] not found: {path}", file=sys.stderr)
            sys.exit(1)

    stats = build(labels_path, scan_path, Path(args.out))

    print(f"  training rows      : {stats['rows']}  (tp={stats['tp']} fp={stats['fp']})")
    usable = stats["tp"] + stats["fp"]
    if usable:
        base = max(stats["tp"], stats["fp"]) / usable
        print(f"  base rate          : {base:.3f}")
    if stats["unmatched_findings"]:
        print(f"  findings unmatched : {stats['unmatched_findings']}")
    print()
    print("  Recall — measurable because the labels do not come from a scanner")
    print(f"     true vulnerabilities : {stats['true_cases']}")
    print(f"     detected             : {stats['detected']}")
    print(f"     missed               : {stats['missed']}")
    if stats["true_cases"]:
        print(f"     recall               : {stats['detected']/stats['true_cases']*100:.1f}%")
    if stats["missed_by_category"]:
        print("     missed by category:")
        for category, count in stats["missed_by_category"]:
            print(f"        {category:<18} {count}")
    print()
    print(f"  saved → {stats['out_path']}")


if __name__ == "__main__":
    main()
