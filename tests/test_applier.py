"""
Tests for RemediationApplier — the only component that writes to a repository.

The cases that matter are the ones where it must NOT write, and the ones
where it must put the file back.
"""

from __future__ import annotations

import pytest

from sentinel.applier import ApplyOutcome, RemediationApplier
from sentinel.dependency_fix import DependencyRemediator
from sentinel.schemas import RemediationProposal, SecurityFinding
from sentinel.testrunner import TestRunner

_REQUIREMENTS = "Flask==0.12.2\nPyYAML==3.13\nurllib3==1.24.1\n"


def _finding() -> SecurityFinding:
    return SecurityFinding(
        canonical_id="dep1",
        scanner="trivy",
        rule_id="CVE-2017-18342",
        file_path="requirements.txt",
        line_start=1,
        line_end=1,
        severity="critical",
        confidence="high",
        message="PyYAML@3.13 has CVE-2017-18342 (severity: CRITICAL). Fixed in: 5.1",
        package_name="PyYAML",
        installed_version="3.13",
        fixed_version="5.1",
    )


def _repo(tmp_path, with_tests: str | None = None):
    (tmp_path / "requirements.txt").write_text(_REQUIREMENTS, encoding="utf-8")
    if with_tests is not None:
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "test_suite.py").write_text(with_tests, encoding="utf-8")
    return tmp_path


class TestProvenanceGate:
    def test_model_patches_are_refused(self, tmp_path):
        repo = _repo(tmp_path)
        proposal = RemediationProposal(
            finding_id="x",
            patch_diff="--- a/requirements.txt\n+++ b/requirements.txt\n@@ -2,1 +2,1 @@\n-PyYAML==3.13\n+PyYAML==5.1\n",
            rationale="model wrote this",
            generated_by="qwen2.5-coder:3b",
        )
        result = RemediationApplier(repo).apply(proposal, _finding())

        assert result.outcome is ApplyOutcome.REFUSED_REQUIRES_DEVELOPER
        assert not result.repository_changed
        assert (repo / "requirements.txt").read_text(encoding="utf-8") == _REQUIREMENTS

    def test_nosec_suppressions_are_refused(self, tmp_path):
        # Suppressions hide a finding rather than fix it.
        repo = _repo(tmp_path)
        proposal = RemediationProposal(
            finding_id="x", patch_diff="--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+a  # nosec\n",
            rationale="suppress", generated_by="rule_based",
        )
        assert proposal.requires_developer_action
        result = RemediationApplier(repo).apply(proposal, _finding())
        assert result.outcome is ApplyOutcome.REFUSED_REQUIRES_DEVELOPER

    def test_advisory_patches_are_deterministic(self, tmp_path):
        repo = _repo(tmp_path)
        proposal = DependencyRemediator(repo).generate(_finding())
        assert proposal.is_deterministic
        assert not proposal.requires_developer_action

    def test_caller_cannot_force_autonomy(self):
        # requires_developer_action is derived, not accepted from input.
        proposal = RemediationProposal(
            finding_id="x", patch_diff="d", rationale="r",
            generated_by="qwen2.5-coder:3b", requires_developer_action=False,
        )
        assert proposal.requires_developer_action is True


class TestApplyAndRollback:
    def test_applies_when_tests_pass(self, tmp_path):
        repo = _repo(tmp_path, with_tests="def test_ok():\n    assert True\n")
        proposal = DependencyRemediator(repo).generate(_finding())
        applier = RemediationApplier(repo, TestRunner(allow_execution=True, timeout=120))

        result = applier.apply(proposal, _finding())

        assert result.outcome is ApplyOutcome.APPLIED
        assert result.repository_changed
        content = (repo / "requirements.txt").read_text(encoding="utf-8")
        assert "PyYAML==5.1" in content
        assert "Flask==0.12.2" in content  # untouched

    def test_reverts_when_tests_fail(self, tmp_path):
        repo = _repo(tmp_path, with_tests="def test_bad():\n    assert False\n")
        proposal = DependencyRemediator(repo).generate(_finding())
        applier = RemediationApplier(repo, TestRunner(allow_execution=True, timeout=120))

        result = applier.apply(proposal, _finding())

        assert result.outcome is ApplyOutcome.ROLLED_BACK_TESTS_FAILED
        assert not result.repository_changed
        assert (repo / "requirements.txt").read_text(encoding="utf-8") == _REQUIREMENTS

    def test_no_suite_reverts_by_default(self, tmp_path):
        # Absence of tests is absence of evidence, not success.
        repo = _repo(tmp_path)
        proposal = DependencyRemediator(repo).generate(_finding())
        applier = RemediationApplier(repo, TestRunner(allow_execution=True))

        result = applier.apply(proposal, _finding())

        assert result.outcome is ApplyOutcome.ROLLED_BACK_TESTS_FAILED
        assert (repo / "requirements.txt").read_text(encoding="utf-8") == _REQUIREMENTS

    def test_no_suite_can_be_accepted_explicitly(self, tmp_path):
        repo = _repo(tmp_path)
        proposal = DependencyRemediator(repo).generate(_finding())
        applier = RemediationApplier(repo, TestRunner(allow_execution=True))

        result = applier.apply(proposal, _finding(), require_tests=False)

        assert result.outcome is ApplyOutcome.APPLIED
        assert "PyYAML==5.1" in (repo / "requirements.txt").read_text(encoding="utf-8")
        assert "without test evidence" in result.detail

    def test_missing_file_is_refused_not_created(self, tmp_path):
        repo = _repo(tmp_path)
        proposal = DependencyRemediator(repo).generate(_finding())
        (repo / "requirements.txt").unlink()

        result = RemediationApplier(repo).apply(proposal, _finding())

        assert result.outcome is ApplyOutcome.REFUSED_PREFLIGHT
        assert not (repo / "requirements.txt").exists()

    def test_leaves_no_backup_behind_on_success(self, tmp_path):
        repo = _repo(tmp_path, with_tests="def test_ok():\n    assert True\n")
        proposal = DependencyRemediator(repo).generate(_finding())
        applier = RemediationApplier(repo, TestRunner(allow_execution=True, timeout=120))

        result = applier.apply(proposal, _finding())

        assert result.outcome is ApplyOutcome.APPLIED
        assert result.backup_path == ""
