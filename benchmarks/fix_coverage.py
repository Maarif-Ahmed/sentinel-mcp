"""How many findings get a deterministic fix, and does the rescan confirm it?

For every finding with a fixed-rewrite rule in the scan results under a
directory, build the proposal, apply it to a temporary copy, and ask the
scanner whether the finding is gone. A rewrite that does not make the finding
disappear is counted separately: it parses, but it did not fix anything.

    python -m benchmarks.fix_coverage benchmarks/results/realvuln [sql cmd ...]
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from sentinel.rule_fix import RuleTransformRemediator, _kind_for
from sentinel.schemas import SecurityFinding
from sentinel.verification import ProposalValidator


def main() -> None:
    root = Path(sys.argv[1])
    only = set(sys.argv[2:])  # optional: restrict to these fix kinds
    total, fixable = Counter(), Counter()
    outcome: dict[str, Counter] = defaultdict(Counter)
    for scan in sorted(root.glob("*/scan_results.json")):
        payload = json.loads(scan.read_text(encoding="utf-8"))
        repo = Path(payload["meta"]["repo"])
        if not repo.exists():
            continue
        remediator, validator = RuleTransformRemediator(repo), ValidatorCache(repo)
        for row in payload["findings"]:
            try:
                finding = SecurityFinding(**row["finding"])
            except Exception:
                continue
            kind = _kind_for(finding)
            if kind is None or (only and kind not in only) or not finding.file_path.endswith(".py"):
                continue
            total[kind] += 1
            proposal = remediator.generate(finding)
            if proposal is None:
                continue
            fixable[kind] += 1
            v = validator.get().validate(proposal.patch_diff, finding)
            ok = v.get("applies_cleanly") and v.get("syntax_valid")
            gone = v.get("finding_undetected")
            outcome[kind]["applies+syntax" if ok else "does not apply"] += 1
            if ok and gone is True:
                outcome[kind]["rescan: finding gone"] += 1
            elif ok and gone is False:
                outcome[kind]["rescan: STILL reported"] += 1
            elif ok:
                outcome[kind]["rescan: inconclusive"] += 1
    print(f"{'kind':<6}{'findings':>9}{'rewritten':>10}   outcomes")
    for kind in sorted(total):
        print(f"{kind:<6}{total[kind]:>9}{fixable[kind]:>10}   {dict(outcome[kind])}")


class ValidatorCache:
    def __init__(self, repo: Path) -> None:
        self._repo, self._v = repo, None

    def get(self) -> ProposalValidator:
        if self._v is None:
            self._v = ProposalValidator(self._repo)
        return self._v


if __name__ == "__main__":
    main()
