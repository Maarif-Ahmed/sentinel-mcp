"""
benchmarks/realvuln.py — ground truth and recall from the RealVuln benchmark.

RealVuln (Apache-2.0, https://github.com/kolega-ai/Real-Vuln-Benchmark) pins
real, intentionally vulnerable applications to a commit and lists, per
repository, the vulnerabilities found by manual review (file, line range,
primary and acceptable CWEs) plus "false-positive traps": code that looks
vulnerable and is not. This module scans the human-authored Python and
JavaScript repositories and labels each reported finding by matching it
against that list.

Matching (the benchmark's own rule): same file, CWE among the entry's
acceptable CWEs, and the finding's line within 10 lines of the entry's range.

    matched_vuln   finding matches a vulnerable entry            -> tp
    matched_trap   finding matches a false-positive trap         -> fp
    unmatched      matches nothing                               -> fp (weak)

`unmatched` is NOT proof of a false alarm: the list records what the
reviewers found, so a real bug they did not list reads as a false alarm. Each
row records its basis so the strong labels can be used on their own
(`--strict`). Dependency findings are not scanned: the list covers code.

Because the list is independent of any scanner, recall is measurable: the
share of vulnerable entries that some scanner matched.

    python -m benchmarks.realvuln --gt-dir <RealVuln>/ground-truth \
        --repos <dir of pinned clones> [--strict]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from benchmarks.harness import _build_scanners
from sentinel.orchestrator import ScanOrchestrator

_RESULTS = Path(os.environ.get("SENTINEL_RV_RESULTS") or Path(__file__).parent / "results" / "realvuln")
LINE_WINDOW = 10
PROVENANCE = "realvuln-manual-review"


def _norm(path: str) -> str:
    return path.replace("\\", "/").lstrip("./").lower()


def _same_file(finding_path: str, gt_path: str) -> bool:
    a, b = _norm(finding_path), _norm(gt_path)
    return a == b or a.endswith("/" + b) or b.endswith("/" + a)


def _cwe_num(cwe: str | None) -> str:
    return "".join(ch for ch in str(cwe or "") if ch.isdigit())


def match_entry(finding: dict, entries: list[dict]) -> dict | None:
    """First GT entry the finding matches under the benchmark's rule."""
    cwe = _cwe_num(finding.get("cwe_id"))
    if not cwe:
        return None
    line = finding.get("line_start") or 0
    for e in entries:
        if not _same_file(finding.get("file_path", ""), e["file"]):
            continue
        acceptable = {_cwe_num(c) for c in e.get("acceptable_cwes", [])} | {_cwe_num(e["primary_cwe"])}
        loc = e["location"]
        lo, hi = loc["start_line"] - LINE_WINDOW, loc["end_line"] + LINE_WINDOW
        if cwe in acceptable and lo <= line <= hi:
            return e
    return None


def label_repo(repo_id: str, gt: dict, rows: list[dict]) -> tuple[list[dict], dict]:
    entries = gt["findings"]
    vulns = [e for e in entries if e["is_vulnerable"]]
    traps = [e for e in entries if not e["is_vulnerable"]]
    out: list[dict] = []
    hit: dict[str, set[str]] = {}  # entry id -> scanners that matched it

    for row in rows:
        f, ctx, risk = row.get("finding", {}), row.get("context", {}), row.get("risk", {})
        v = match_entry(f, vulns)
        t = None if v else match_entry(f, traps)
        basis = "matched_vuln" if v else "matched_trap" if t else "unmatched"
        if v:
            names = {f.get("scanner", "")} | set(f.get("corroborated_by") or [])
            hit.setdefault(v["id"], set()).update(names)
        out.append({
            "canonical_id": f.get("canonical_id", ""),
            "scanner": f.get("scanner", ""),
            "rule_id": f.get("rule_id", ""),
            "cwe_id": f.get("cwe_id") or "",
            "file_path": f.get("file_path", ""),
            "line_start": f.get("line_start", 1),
            "severity": f.get("severity", "low"),
            "ranked_severity": risk.get("ranked_severity", "low"),
            "score": float(risk.get("score", 0.0)),
            "route_path": ctx.get("route_path") or "",
            "consensus_label": "tp" if v else "fp",
            "annotation_mode": "benchmark_labels",
            "annotated_by": PROVENANCE,
            "label_basis": basis,
            "benchmark_entry": (v or t or {}).get("id", ""),
            "benchmark_class": (v or t or {}).get("vulnerability_class", ""),
        })
    stats = {"vulnerable": len(vulns), "traps": len(traps), "found": len(hit), "by_scanner": {}}
    for names in hit.values():
        for n in names:
            stats["by_scanner"][n] = stats["by_scanner"].get(n, 0) + 1
    return out, stats


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--gt-dir", required=True)
    p.add_argument("--repos", required=True)
    p.add_argument("--languages", nargs="+", default=["python", "javascript"])
    p.add_argument("--scanners", nargs="+", default=["bandit", "semgrep", "webcheck"])
    p.add_argument("--strict", action="store_true", help="report on the strong-label rows only (both files are always written)")
    p.add_argument("--only", nargs="+", default=None)
    args = p.parse_args()

    scanners = _build_scanners(args.scanners)
    if not scanners:
        sys.exit("no scanners available")
    orchestrator = ScanOrchestrator(scanners=scanners)

    all_rows: list[dict] = []
    totals = {"vulnerable": 0, "traps": 0, "found": 0}
    per_scanner: dict[str, int] = {}
    for gt_file in sorted(Path(args.gt_dir).glob("*/ground-truth.json")):
        gt = json.loads(gt_file.read_text(encoding="utf-8"))
        if gt["language"] not in args.languages or gt["authorship"] != "human_authored":
            continue
        if args.only and gt["repo_id"] not in args.only:
            continue
        repo = Path(args.repos) / gt["repo_id"]
        if not repo.exists():
            print(f"[skip] {gt['repo_id']}: not cloned")
            continue
        t0 = time.time()
        try:
            enriched = orchestrator.scan(repo)
        except Exception as exc:  # one broken repo must not end the run
            print(f"[FAIL] {gt['repo_id']}: {str(exc)[:100]}")
            continue
        rows = [ef.to_dict() for ef in enriched]
        # canonical_id is file+line+CWE, and many of these apps share names like
        # app.py. Scope it by repository so rows from different apps cannot
        # collide in the combined dataset or in the scan index.
        for row in rows:
            fnd = row.get("finding", {})
            fnd["canonical_id"] = f"{gt['repo_id']}:{fnd.get('canonical_id', '')}"
        out_dir = _RESULTS / gt["repo_id"]
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "scan_results.json").write_text(
            json.dumps({"meta": {"repo": str(repo), "commit": gt["commit_sha"]}, "findings": rows}, indent=1),
            encoding="utf-8",
        )
        labelled, st = label_repo(gt["repo_id"], gt, rows)
        for r in labelled:
            r["source_repo"] = gt["repo_id"]
        all_rows.extend(labelled)
        for k in totals:
            totals[k] += st[k]
        for n, c in st["by_scanner"].items():
            per_scanner[n] = per_scanner.get(n, 0) + c
        print(f"{gt['repo_id']:<42} {len(rows):>4} findings  {st['found']:>3}/{st['vulnerable']:<3} vulns found  ({time.time()-t0:.0f}s)", flush=True)

    # Two files: every finding (weak fp labels included), and only those with a
    # strong basis. The combined dataset uses the strict one.
    out = _RESULTS / "ground_truth.json"
    out.write_text(json.dumps(all_rows, indent=2), encoding="utf-8")
    strict_rows = [r for r in all_rows if r["label_basis"] != "unmatched"]
    (_RESULTS / "ground_truth_strict.json").write_text(json.dumps(strict_rows, indent=2), encoding="utf-8")
    if args.strict:
        all_rows = strict_rows

    n = len(all_rows)
    tp = sum(r["consensus_label"] == "tp" for r in all_rows)
    basis = {b: sum(r["label_basis"] == b for r in all_rows) for b in ("matched_vuln", "matched_trap", "unmatched")}
    print(f"\nrows {n}  tp={tp} fp={n - tp}  basis={basis}")
    print(f"recall: {totals['found']}/{totals['vulnerable']} vulnerable entries matched by at least one finding "
          f"({100 * totals['found'] / max(1, totals['vulnerable']):.1f}%); traps listed: {totals['traps']}")
    print(f"  per scanner (incl. corroborating): {per_scanner}")
    print(f"saved → {out}")


if __name__ == "__main__":
    main()
