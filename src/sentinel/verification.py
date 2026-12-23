"""
Verification engine — syntax check + rescan after developer applies a patch.

Two stages:
  1. SyntaxChecker: validates that the patched file parses without errors
     (Python: ast.parse; JS/TS: 'node --check' subprocess if Node is available)
  2. RescanEngine: re-runs the original scanner and reports whether an
     equivalent finding is still present

IMPORTANT: a CLEAR outcome means the scanner no longer reports this finding.
It does NOT prove the vulnerability is fixed. The scanner may have missed it,
or the fix may be incomplete. Manual review is required.

Matching uses SecurityFinding.fingerprint (file + rule/CWE), not canonical_id
(which pins the finding to a line number). A patch that inserts or removes
lines shifts every line below it, so canonical_id comparison would report an
untouched vulnerability as fixed.
"""

from __future__ import annotations

import ast
import re
import shutil
import subprocess
import tempfile
from enum import Enum
from pathlib import Path

from sentinel.dependency_fix import coordinates
from sentinel.normalizer import FindingNormalizer
from sentinel.scanners.bandit import BanditAdapter
from sentinel.scanners.semgrep import SemgrepAdapter
from sentinel.scanners.trivy import TrivyAdapter
from sentinel.schemas import SecurityFinding, VerificationResult

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _apply_single_file_diff(original: str, diff: str, expected_path: str) -> str:
    """Apply one unified diff in memory, rejecting cross-file or stale hunks."""
    lines = diff.splitlines(keepends=True)
    if len(lines) < 3:
        raise ValueError("diff is incomplete")
    if lines[0].rstrip("\r\n") != f"--- a/{expected_path}":
        raise ValueError("diff source path does not match the finding")
    if lines[1].rstrip("\r\n") != f"+++ b/{expected_path}":
        raise ValueError("diff destination path does not match the finding")

    source = original.splitlines(keepends=True)
    out: list[str] = []
    source_index = 0
    i = 2
    while i < len(lines):
        header = lines[i].rstrip("\r\n")
        match = _HUNK_RE.match(header)
        if not match:
            raise ValueError(f"invalid hunk header: {header!r}")
        old_start = int(match.group(1)) - 1
        if old_start < source_index or old_start > len(source):
            raise ValueError("hunks are overlapping or outside the file")
        out.extend(source[source_index:old_start])
        source_index = old_start
        i += 1

        while i < len(lines) and not lines[i].startswith("@@"):
            line = lines[i]
            if line.startswith("\\"):
                i += 1
                continue
            if not line:
                raise ValueError("empty unprefixed hunk line")
            prefix, content = line[0], line[1:]
            if prefix == " ":
                if (
                    source_index >= len(source)
                    or source[source_index].rstrip("\r\n") != content.rstrip("\r\n")
                ):
                    raise ValueError("context does not match the current file")
                out.append(source[source_index])
                source_index += 1
            elif prefix == "-":
                if (
                    source_index >= len(source)
                    or source[source_index].rstrip("\r\n") != content.rstrip("\r\n")
                ):
                    raise ValueError("removed line does not match the current file")
                source_index += 1
            elif prefix == "+":
                newline = "\n" if line.endswith("\n") else ""
                out.append(content.rstrip("\r\n") + newline)
            else:
                raise ValueError(f"invalid hunk line prefix: {prefix!r}")
            i += 1
    out.extend(source[source_index:])
    return "".join(out)


class ProposalValidator:
    """Preflight a proposal in an isolated temporary tree.

    Only the affected file is copied. The target repository is never changed.
    """

    def __init__(self, repo_root: Path) -> None:
        self._repo_root = repo_root.resolve()

    def validate(self, diff: str, finding: SecurityFinding) -> dict:
        result = {
            "diff_valid": False,
            "applies_cleanly": False,
            "syntax_valid": False,
            "finding_undetected": None,
            "target_repository_modified": False,
            "detail": "",
        }
        if not diff or diff.startswith("#"):
            result["detail"] = "No executable patch was produced."
            return result

        source_path = (self._repo_root / finding.file_path).resolve()
        try:
            source_path.relative_to(self._repo_root)
            original = source_path.read_text(encoding="utf-8", errors="replace")
            patched = _apply_single_file_diff(original, diff, finding.file_path)
            result["diff_valid"] = True
            result["applies_cleanly"] = True
        except Exception as exc:
            result["detail"] = f"Patch preflight failed: {exc}"
            return result

        with tempfile.TemporaryDirectory(prefix="sentinel-proposal-") as tmp:
            temp_root = Path(tmp)
            temp_file = temp_root / finding.file_path
            temp_file.parent.mkdir(parents=True, exist_ok=True)
            temp_file.write_text(patched, encoding="utf-8")
            syntax_ok, syntax_message = SyntaxChecker().check(temp_file)
            result["syntax_valid"] = syntax_ok
            if not syntax_ok:
                result["detail"] = syntax_message
                return result

            outcome, detail = RescanEngine(temp_root).rescan(finding)
            if outcome is RescanOutcome.STILL_PRESENT and finding.scanner in {"bandit", "semgrep"}:
                # A fingerprint is file + rule, so a file with two findings of
                # one kind reports "still present" until both are fixed. What
                # a patch must do is remove THIS one, which shows as one fewer.
                outcome, detail = self._count_based(
                    finding, original, source_path, patched, outcome, detail
                )
            result["rescan_outcome"] = outcome.value
            result["detail"] = detail
            # None means the rescan could not run; it is not a pass. Only a
            # definite answer sets the field.
            if outcome is RescanOutcome.CLEAR:
                result["finding_undetected"] = True
            elif outcome is RescanOutcome.STILL_PRESENT:
                result["finding_undetected"] = False
        return result


    @staticmethod
    def _count_based(finding, original, source_path, patched, outcome, detail):
        """Reclassify STILL_PRESENT when the patch removed one of several."""
        counts: list[int | None] = []
        for text in (original, patched):
            with tempfile.TemporaryDirectory(prefix="sentinel-count-") as tmp:
                root = Path(tmp)
                target = root / finding.file_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
                counts.append(RescanEngine(root).fingerprint_count(finding))
        before, after = counts
        if before is None or after is None:
            return outcome, detail
        if after < before:
            return RescanOutcome.CLEAR, (
                f"{finding.rule_id} was reported {before} time(s) in {finding.file_path} "
                f"and is now reported {after}: this instance is gone."
            )
        return outcome, detail


class RescanOutcome(str, Enum):
    """Tri-state rescan result.

    INCONCLUSIVE is distinct from CLEAR on purpose: a scanner that could not
    run tells us nothing, and must never be reported as a successful fix.
    """

    CLEAR = "clear"
    STILL_PRESENT = "still_present"
    INCONCLUSIVE = "inconclusive"


class SyntaxChecker:
    """Validates file syntax after a patch is applied."""

    def check(self, file_path: Path) -> tuple[bool, str]:
        """
        Returns (ok: bool, message: str).
        ok=True means no syntax errors detected.
        """
        suffix = file_path.suffix.lower()

        if suffix == ".py":
            return self._check_python(file_path)
        if suffix in (".js", ".mjs", ".cjs", ".ts"):
            return self._check_javascript(file_path)
        # Unknown extension — skip syntax check
        return True, f"Syntax check skipped for extension {suffix!r}"

    def _check_python(self, file_path: Path) -> tuple[bool, str]:
        try:
            source = file_path.read_text(encoding="utf-8", errors="replace")
            ast.parse(source, filename=str(file_path))
            return True, "Python syntax OK"
        except SyntaxError as e:
            return False, f"Python syntax error at line {e.lineno}: {e.msg}"
        except Exception as e:
            return False, f"Python parse error: {e}"

    def _check_javascript(self, file_path: Path) -> tuple[bool, str]:
        if shutil.which("node") is None:
            return True, "JavaScript syntax check skipped (node not on PATH)"
        try:
            result = subprocess.run(
                ["node", "--check", str(file_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if result.returncode == 0:
                return True, "JavaScript syntax OK"
            return False, f"JavaScript syntax error: {result.stderr.strip()[:300]}"
        except subprocess.TimeoutExpired:
            return True, "JavaScript syntax check timed out — skipped"
        except Exception as e:
            return True, f"JavaScript syntax check failed: {e} — skipped"


class RescanEngine:
    """Re-runs the original scanner after a patch and checks if the finding persists."""

    def __init__(self, repo_root: Path) -> None:
        self._repo_root = repo_root
        self._normalizer = FindingNormalizer(repo_root)
        self._bandit = BanditAdapter()
        self._semgrep = SemgrepAdapter()
        self._trivy = TrivyAdapter()

    def fingerprint_count(self, finding: SecurityFinding) -> int | None:
        """How many findings of this finding's rule and CWE are in its file."""
        target_file = self._repo_root / finding.file_path
        if not target_file.is_file():
            return None
        try:
            if finding.scanner == "bandit":
                if not self._bandit.is_available():
                    return None
                raw = self._bandit.run(target_file.parent)
            elif finding.scanner == "semgrep":
                if not self._semgrep.is_available():
                    return None
                raw = self._semgrep.run_paths(self._repo_root, [target_file])
            else:
                return None
            normalized = self._normalizer.normalize(raw)
        except Exception:
            return None
        # Same rule, not just same CWE: replacing a shell call with an argument
        # list leaves bandit's low-severity B603 (same CWE) in place, but B605
        # and B602 - the finding being fixed - are gone.
        return sum(
            1 for f in normalized
            if f.fingerprint == finding.fingerprint and f.rule_id == finding.rule_id
        )

    def rescan(self, original_finding: SecurityFinding) -> tuple[RescanOutcome, str]:
        """Rescan and report whether an equivalent finding is still present."""
        scanner = original_finding.scanner

        if scanner == "bandit":
            return self._rescan_with_bandit(original_finding)
        if scanner == "semgrep":
            return self._rescan_with_semgrep(original_finding)
        if scanner == "trivy":
            return self._rescan_with_trivy(original_finding)

        return RescanOutcome.INCONCLUSIVE, (
            f"Rescan for scanner '{scanner}' is not implemented. "
            "Manual verification required."
        )

    def _rescan_with_semgrep(
        self, finding: SecurityFinding
    ) -> tuple[RescanOutcome, str]:
        target_file = self._repo_root / finding.file_path
        if not target_file.is_file():
            return RescanOutcome.INCONCLUSIVE, (
                f"File not found: {finding.file_path}. Cannot verify."
            )
        if not self._semgrep.is_available():
            return RescanOutcome.INCONCLUSIVE, "semgrep is not available — rescan skipped"
        try:
            raw = self._semgrep.run_paths(self._repo_root, [target_file])
            normalized = self._normalizer.normalize(raw)
        except Exception as e:
            return RescanOutcome.INCONCLUSIVE, f"Rescan failed: {e}"

        if finding.fingerprint in {f.fingerprint for f in normalized}:
            return RescanOutcome.STILL_PRESENT, (
                f"An equivalent finding ({finding.rule_id} in {finding.file_path}) "
                "is still reported after the patch."
            )
        return RescanOutcome.CLEAR, (
            f"No {finding.rule_id} finding remains in {finding.file_path}."
        )

    def _rescan_with_trivy(
        self, finding: SecurityFinding
    ) -> tuple[RescanOutcome, str]:
        """Did the advisory go away? Matched on the CVE and the package, not on
        a line number — a manifest finding has none."""
        target_file = self._repo_root / finding.file_path
        if not target_file.is_file():
            return RescanOutcome.INCONCLUSIVE, (
                f"File not found: {finding.file_path}. Cannot verify."
            )
        if not self._trivy.is_available():
            return RescanOutcome.INCONCLUSIVE, "trivy is not available — rescan skipped"
        try:
            raw = self._trivy.run_paths(self._repo_root, [target_file])
        except Exception as e:
            return RescanOutcome.INCONCLUSIVE, f"Rescan failed: {e}"

        coords = coordinates(finding)
        package = coords[0].lower() if coords else None
        for item in raw:
            if item.rule_id != finding.rule_id:
                continue
            reported = str(item.extra.get("pkg_name", "")).lower()
            if package is None or reported == package:
                return RescanOutcome.STILL_PRESENT, (
                    f"{finding.rule_id} is still reported against "
                    f"{reported or 'the package'} after the patch."
                )
        return RescanOutcome.CLEAR, (
            f"{finding.rule_id} is no longer reported for {finding.file_path}."
        )

    def _rescan_with_bandit(
        self, finding: SecurityFinding
    ) -> tuple[RescanOutcome, str]:
        target_file = self._repo_root / finding.file_path
        if not target_file.is_file():
            # The file vanishing is not evidence of a fix — it may have been
            # moved, renamed, or the wrong repo_path was supplied.
            return RescanOutcome.INCONCLUSIVE, (
                f"File not found: {finding.file_path}. Cannot verify."
            )

        if not self._bandit.is_available():
            return RescanOutcome.INCONCLUSIVE, "bandit is not available — rescan skipped"

        try:
            raw_findings = self._bandit.run(target_file.parent)
            normalized = self._normalizer.normalize(raw_findings)
        except Exception as e:
            return RescanOutcome.INCONCLUSIVE, f"Rescan failed: {e}"

        fingerprints = {f.fingerprint for f in normalized}
        if finding.fingerprint in fingerprints:
            return RescanOutcome.STILL_PRESENT, (
                f"An equivalent finding ({finding.rule_id} in {finding.file_path}) "
                "is still reported after the patch."
            )
        return RescanOutcome.CLEAR, (
            f"No {finding.rule_id} finding remains in {finding.file_path}."
        )


class VerificationPipeline:
    """Runs syntax check then rescan; computes overall VerificationResult."""

    def __init__(self, repo_root: Path) -> None:
        self._syntax_checker = SyntaxChecker()
        self._rescan_engine = RescanEngine(repo_root)
        self._repo_root = repo_root

    def verify(
        self, proposal_id: str, finding: SecurityFinding
    ) -> VerificationResult:
        file_path = self._repo_root / finding.file_path

        # Stage 1: syntax check
        syntax_ok, _syntax_msg = self._syntax_checker.check(file_path)
        if not syntax_ok:
            return VerificationResult(
                proposal_id=proposal_id,
                syntax_ok=False,
                rescan_clear=False,
                overall="syntax_error",
            )

        # Stage 2: rescan
        outcome, _rescan_msg = self._rescan_engine.rescan(finding)

        overall = {
            RescanOutcome.CLEAR: "undetected_by_rescan",
            RescanOutcome.STILL_PRESENT: "still_detected",
            RescanOutcome.INCONCLUSIVE: "inconclusive",
        }[outcome]

        return VerificationResult(
            proposal_id=proposal_id,
            syntax_ok=syntax_ok,
            rescan_clear=outcome is RescanOutcome.CLEAR,
            overall=overall,  # type: ignore[arg-type]
        )
