"""
benchmarks/owasp_benchmark.py — ground truth and scanner scoring from the OWASP Benchmark.

The other targets are labelled by annotators, so their ground truth records
who labelled it and how far the annotators agreed. This suite ships its own
labels: `expectedresults-0.1.csv` states, per generated test case, whether
the construct is a real vulnerability. No annotation is involved and Cohen's
κ does not apply, so the provenance is recorded as `benchmark_labels`.

Relevance
---------
A test case plants ONE weakness, named by its category. A finding is
relevant to a case only if it concerns that weakness. Anything else in the
file is not a detection of it: Bandit's informational "import xml" notice
says nothing about XPath injection, and counting it as a hit overstated
recall and put a `tp` label on findings that are not vulnerabilities. This
follows how the Benchmark itself is scored, where only findings of the
test's own CWE count.

  - a finding is relevant when its CWE belongs to the category's CWE family,
    or its rule is one the category names explicitly (where a tool uses a
    different CWE number for the same weakness);
  - import notices (Bandit B401-B415) are never detections;
  - a finding is `tp` only if it is relevant AND the case is a real
    vulnerability; every other finding is `fp`.

Scoring
-------
TPR is the share of real cases with a relevant finding; FPR is the share of
safe cases with one. TPR − FPR is the Benchmark's own score: a tool that
flags everything scores 0, and a tool that flags nothing scores 0 too.

Because the labels do not come from a scanner, recall is measurable. Every
other dataset here contains only findings a scanner reported, so a
vulnerability no scanner saw leaves no row and cannot be counted as missed.

Caveat worth carrying into any result: the cases are generated, not real.
A rule's precision on this suite reflects how the suite was built.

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
_CWE_RE = re.compile(r"(\d+)")
_ROOT = Path(__file__).resolve().parent

# category -> CWE numbers that count as that weakness.
CATEGORY_CWES: dict[str, set[int]] = {
    "pathtraver":      {22, 23, 36, 73},
    "xpathi":          {643},
    "weakrand":        {330, 331, 338},
    "hash":            {326, 327, 328},
    "securecookie":    {614},
    "redirect":        {601},
    "trustbound":      {501},
    # Bandit files eval/exec under CWE-78, so it belongs to both families.
    "codeinj":         {94, 95, 96, 78},
    "deserialization": {502},
    "xss":             {79, 80},
    "sqli":            {89},
    "cmdi":            {78, 77},
    "xxe":             {611, 776, 827},
    "ldapi":           {90},
}

# Where a tool reports the weakness under a different CWE number.
CATEGORY_RULES: dict[str, set[str]] = {
    # Bandit reports yaml.load as CWE-20; it is unsafe deserialization.
    "deserialization": {"B506"},
}

# Bandit B401-B415 report that a risky module was imported, not that it was
# misused. They are noise by design, never detections.
IMPORT_NOTICES = {f"B{n}" for n in range(401, 416)}


def cwe_number(value: object) -> int | None:
    match = _CWE_RE.search(str(value or ""))
    return int(match.group(1)) if match else None


def is_relevant(category: str, finding: dict) -> bool:
    rule = str(finding.get("rule_id", ""))
    if rule in IMPORT_NOTICES:
        return False
    if rule in CATEGORY_RULES.get(category, set()):
        return True
    cwe = cwe_number(finding.get("cwe_id"))
    return cwe is not None and cwe in CATEGORY_CWES.get(category, set())


def scanners_of(finding: dict) -> set[str]:
    """Every scanner that reported this finding, including those merged in."""
    names = {str(finding.get("scanner", ""))}
    names.update(str(s) for s in finding.get("corroborated_by", []) or [])
    return {n for n in names if n}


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
    # case -> scanner -> has a relevant finding
    relevant_by_case: dict[str, dict[str, bool]] = collections.defaultdict(dict)

    for row in rows:
        finding = row.get("finding", {})
        context = row.get("context", {})
        risk = row.get("risk", {})

        case = case_of(finding.get("file_path", ""))
        if case is None or case not in labels:
            unmatched += 1
            continue

        category, is_real, cwe = labels[case]
        relevant = is_relevant(category, finding)
        if relevant:
            for name in scanners_of(finding):
                relevant_by_case[case][name] = True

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
            "consensus_label": "tp" if (relevant and is_real) else "fp",
            "annotation_mode": "benchmark_labels",
            "annotated_by":    "owasp-benchmark-python-0.1",
            "benchmark_case":  case,
            "benchmark_category": category,
            "benchmark_relevant": relevant,
        })

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(ground_truth, indent=2), encoding="utf-8")

    return {
        "rows": ground_truth,
        "labels": labels,
        "relevant_by_case": relevant_by_case,
        "unmatched_findings": unmatched,
        "out_path": str(out_path),
    }


def score_scanner(
    labels: dict[str, tuple[str, bool, str]],
    relevant_by_case: dict[str, dict[str, bool]],
    scanner: str | None,
    category: str | None = None,
) -> dict:
    """TPR/FPR for one scanner (or all of them when scanner is None)."""
    real = safe = hit_real = hit_safe = 0
    for case, (cat, is_real, _cwe) in labels.items():
        if category is not None and cat != category:
            continue
        flagged = relevant_by_case.get(case, {})
        hit = bool(flagged) if scanner is None else bool(flagged.get(scanner))
        if is_real:
            real += 1
            hit_real += hit
        else:
            safe += 1
            hit_safe += hit
    tpr = hit_real / real if real else float("nan")
    fpr = hit_safe / safe if safe else float("nan")
    return {
        "real": real, "safe": safe, "detected": hit_real, "false_alarms": hit_safe,
        "tpr": tpr, "fpr": fpr, "score": tpr - fpr,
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

    result = build(labels_path, scan_path, Path(args.out))
    rows, labels, rel = result["rows"], result["labels"], result["relevant_by_case"]

    tp = sum(1 for r in rows if r["consensus_label"] == "tp")
    fp = len(rows) - tp
    irrelevant = sum(1 for r in rows if not r["benchmark_relevant"])
    print(f"  training rows       : {len(rows)}  (tp={tp} fp={fp})")
    if rows:
        print(f"  base rate           : {max(tp, fp) / len(rows):.3f}")
    print(f"  irrelevant findings : {irrelevant}  (labelled fp: not the case's weakness)")
    if result["unmatched_findings"]:
        print(f"  findings unmatched  : {result['unmatched_findings']}")

    print()
    print("  Scanner score — TPR is recall, FPR the false-alarm rate, score = TPR − FPR")
    print(f"     {'scanner':<10} {'TPR':>6} {'FPR':>6} {'score':>7}   detected / real   alarms / safe")
    print("     " + "-" * 68)
    names = sorted({n for flagged in rel.values() for n in flagged})
    for label, key in [*[(n, n) for n in names], ("combined", None)]:
        s = score_scanner(labels, rel, key)
        print(f"     {label:<10} {s['tpr']*100:>5.1f}% {s['fpr']*100:>5.1f}% {s['score']*100:>6.1f}"
              f"   {s['detected']:>4} / {s['real']:<4}      {s['false_alarms']:>4} / {s['safe']:<4}")

    print()
    print("  By category (combined) — what is still missed")
    print(f"     {'category':<16} {'real':>5} {'TPR':>6} {'FPR':>6} {'score':>7}")
    print("     " + "-" * 44)
    categories = sorted({c for c, _r, _w in labels.values()})
    scored = [(c, score_scanner(labels, rel, None, c)) for c in categories]
    for cat, s in sorted(scored, key=lambda item: item[1]["score"]):
        print(f"     {cat:<16} {s['real']:>5} {s['tpr']*100:>5.0f}% {s['fpr']*100:>5.0f}% {s['score']*100:>6.0f}")

    print()
    print(f"  saved → {result['out_path']}")


if __name__ == "__main__":
    main()
