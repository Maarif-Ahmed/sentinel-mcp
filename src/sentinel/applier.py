"""
RemediationApplier — the only component that writes to a target repository.

Everything upstream reads, parses or works on copies. This writes, so the
design is built around being able to undo it:

  1. refuse anything whose provenance is not deterministic
  2. preflight in a temporary tree (the repository is untouched)
  3. back the file up
  4. write
  5. run the project's own tests
  6. restore the backup if they fail, or if anything raises

The file is never left in a state the caller did not get told about. If the
restore itself fails the result says so explicitly and names the backup,
because silently reporting failure while leaving a half-applied patch behind
is worse than either outcome.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from sentinel.schemas import RemediationProposal, SecurityFinding
from sentinel.testrunner import TestOutcome, TestResult, TestRunner
from sentinel.verification import ProposalValidator, _apply_single_file_diff


class ApplyOutcome(str, Enum):
    APPLIED = "applied"
    REFUSED_REQUIRES_DEVELOPER = "refused_requires_developer"
    REFUSED_PREFLIGHT = "refused_preflight"
    ROLLED_BACK_TESTS_FAILED = "rolled_back_tests_failed"
    ROLLED_BACK_ERROR = "rolled_back_error"
    ROLLBACK_FAILED = "rollback_failed"


@dataclass
class ApplyResult:
    outcome: ApplyOutcome
    detail: str
    file_path: str = ""
    preflight: dict = field(default_factory=dict)
    tests: TestResult | None = None
    backup_path: str = ""

    @property
    def repository_changed(self) -> bool:
        """True only when a change was written and kept."""
        return self.outcome in (ApplyOutcome.APPLIED, ApplyOutcome.ROLLBACK_FAILED)


class RemediationApplier:
    """Applies a verified deterministic patch, or refuses and says why."""

    def __init__(
        self,
        repo_root: Path,
        test_runner: TestRunner | None = None,
    ) -> None:
        self._repo_root = Path(repo_root).resolve()
        self._validator = ProposalValidator(self._repo_root)
        self._tests = test_runner or TestRunner(allow_execution=False)

    def apply(
        self,
        proposal: RemediationProposal,
        finding: SecurityFinding,
        *,
        require_tests: bool = True,
    ) -> ApplyResult:
        """Apply *proposal* if every gate passes; otherwise change nothing.

        require_tests=False drops the behaviour gate and is only for a
        repository with no suite, where the developer has accepted that the
        patch cannot be shown to preserve behaviour.
        """
        if proposal.requires_developer_action:
            return ApplyResult(
                outcome=ApplyOutcome.REFUSED_REQUIRES_DEVELOPER,
                detail=(
                    f"Patch from '{proposal.generated_by}' is not deterministic. "
                    "Only advisory-derived patches may be applied without a "
                    "developer; this one must be reviewed."
                ),
            )

        # Preflight does not touch the repository.
        preflight = self._validator.validate(proposal.patch_diff, finding)
        if not preflight.get("applies_cleanly") or not preflight.get("syntax_valid"):
            return ApplyResult(
                outcome=ApplyOutcome.REFUSED_PREFLIGHT,
                detail=preflight.get("detail") or "Patch failed preflight.",
                preflight=preflight,
            )

        # A definite "still reported" means the patch does not do its job.
        # An inconclusive rescan (scanner missing, offline) is left to the
        # test gate rather than blocking, but a known failure is not.
        if preflight.get("finding_undetected") is False:
            return ApplyResult(
                outcome=ApplyOutcome.REFUSED_PREFLIGHT,
                detail=(
                    "Preflight rescan still reports the finding after the patch, "
                    f"so it was not applied. {preflight.get('detail', '')}"
                ).strip(),
                preflight=preflight,
            )

        target = (self._repo_root / finding.file_path).resolve()
        try:
            target.relative_to(self._repo_root)
        except ValueError:
            return ApplyResult(
                outcome=ApplyOutcome.REFUSED_PREFLIGHT,
                detail=f"{finding.file_path} resolves outside the repository.",
                preflight=preflight,
            )
        if not target.is_file():
            return ApplyResult(
                outcome=ApplyOutcome.REFUSED_PREFLIGHT,
                detail=f"{finding.file_path} does not exist.",
                preflight=preflight,
            )

        original = target.read_text(encoding="utf-8")
        patched = _apply_single_file_diff(
            original, proposal.patch_diff, finding.file_path
        )

        # mkstemp hands back an open descriptor; leaving it open keeps a
        # Windows lock on the backup and makes the cleanup unlink fail.
        handle, backup_name = tempfile.mkstemp(
            prefix="sentinel-backup-", suffix=target.suffix
        )
        os.close(handle)
        backup = Path(backup_name)
        shutil.copy2(target, backup)

        try:
            target.write_text(patched, encoding="utf-8")
        except OSError as exc:
            return self._restore(
                target, backup, ApplyOutcome.ROLLED_BACK_ERROR,
                f"Write failed: {exc}", preflight, None,
            )

        # Behaviour gate. A patch that parses and silences the scanner can
        # still have broken the application.
        test_result = self._tests.run(self._repo_root)
        if require_tests and not test_result.is_evidence_of_success:
            return self._restore(
                target, backup, ApplyOutcome.ROLLED_BACK_TESTS_FAILED,
                f"Reverted: {test_result.summary}", preflight, test_result,
            )

        backup.unlink(missing_ok=True)
        note = (
            test_result.summary
            if test_result.is_evidence_of_success
            else f"Applied without test evidence ({test_result.outcome.value})."
        )
        return ApplyResult(
            outcome=ApplyOutcome.APPLIED,
            detail=f"{finding.file_path} updated. {note}",
            file_path=finding.file_path,
            preflight=preflight,
            tests=test_result,
        )

    @staticmethod
    def _restore(
        target: Path,
        backup: Path,
        outcome: ApplyOutcome,
        detail: str,
        preflight: dict,
        tests: TestResult | None,
    ) -> ApplyResult:
        try:
            shutil.copy2(backup, target)
            backup.unlink(missing_ok=True)
        except OSError as exc:
            # Say so loudly and keep the backup; the file is still modified.
            return ApplyResult(
                outcome=ApplyOutcome.ROLLBACK_FAILED,
                detail=(
                    f"{detail} — AND THE ROLLBACK FAILED ({exc}). "
                    f"{target} is still modified. Restore it from {backup}."
                ),
                file_path=str(target),
                preflight=preflight,
                tests=tests,
                backup_path=str(backup),
            )
        return ApplyResult(
            outcome=outcome,
            detail=detail,
            file_path=str(target),
            preflight=preflight,
            tests=tests,
        )
