"""
Tests for the automated-remediation components: deterministic dependency
fixes and the behaviour gate that guards applying anything.
"""

from __future__ import annotations

import json

import pytest

from sentinel.dependency_fix import DependencyRemediator, select_fixed_version
from sentinel.schemas import SecurityFinding
from sentinel.testrunner import TestOutcome, TestRunner


def _dep_finding(**kw) -> SecurityFinding:
    base = dict(
        canonical_id="dep1",
        scanner="trivy",
        rule_id="CVE-2019-11324",
        file_path="requirements.txt",
        line_start=1,
        line_end=1,
        severity="high",
        confidence="high",
        cwe_id="CWE-295",
        message="urllib3@1.24.1 has CVE-2019-11324",
        package_name="urllib3",
        installed_version="1.24.1",
        fixed_version="1.24.2",
    )
    base.update(kw)
    return SecurityFinding(**base)


class TestFixedVersionSelection:
    def test_picks_the_smallest_upgrade_not_the_newest(self):
        # Trivy lists several; 2.0.6 crosses a major version when 1.26.17
        # resolves the same advisory.
        assert select_fixed_version("2.0.6, 1.26.17", "1.24.1") == "1.26.17"

    def test_single_candidate(self):
        assert select_fixed_version("5.1", "3.13") == "5.1"

    def test_never_downgrades(self):
        assert select_fixed_version("1.24.2", "2.0.0") is None

    def test_equal_version_is_not_an_upgrade(self):
        assert select_fixed_version("1.24.2", "1.24.2") is None

    def test_empty_field(self):
        assert select_fixed_version("", "1.0.0") is None


class TestDeterministicFixability:
    def test_dependency_with_fix_is_deterministic(self):
        assert _dep_finding().is_deterministically_fixable

    def test_sast_finding_is_not(self):
        f = SecurityFinding(
            canonical_id="x", scanner="bandit", rule_id="B608",
            file_path="app.py", line_start=3, line_end=3,
            severity="high", confidence="high", message="sqli",
        )
        assert not f.is_deterministically_fixable


class TestRequirementsBump:
    def test_bumps_a_pinned_version(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            "Flask==0.12.2\nurllib3==1.24.1\nrequests==2.19.1\n", encoding="utf-8"
        )
        proposal = DependencyRemediator(tmp_path).generate(_dep_finding())
        assert proposal is not None
        assert "-urllib3==1.24.1" in proposal.patch_diff
        assert "+urllib3==1.24.2" in proposal.patch_diff
        assert proposal.generated_by == "advisory_database"

    def test_leaves_other_packages_alone(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            "Flask==0.12.2\nurllib3==1.24.1\n", encoding="utf-8"
        )
        diff = DependencyRemediator(tmp_path).generate(_dep_finding()).patch_diff
        # Flask appears as an unchanged context line; what matters is that no
        # +/- line touches it.
        touched = [
            l for l in diff.splitlines()
            if l.startswith(("+", "-")) and not l.startswith(("+++", "---"))
            and "Flask" in l
        ]
        assert touched == []

    def test_package_name_normalisation(self, tmp_path):
        # PEP 503: ruamel.yaml, ruamel-yaml and RUAMEL_YAML are one package.
        (tmp_path / "requirements.txt").write_text("RUAMEL_YAML==1.0\n", encoding="utf-8")
        f = _dep_finding(package_name="ruamel.yaml", installed_version="1.0",
                         fixed_version="2.0")
        assert DependencyRemediator(tmp_path).generate(f) is not None

    def test_preserves_extras_and_markers(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            'urllib3[socks]==1.24.1 ; python_version >= "3.8"\n', encoding="utf-8"
        )
        diff = DependencyRemediator(tmp_path).generate(_dep_finding()).patch_diff
        assert "[socks]" in diff
        assert 'python_version >= "3.8"' in diff

    def test_comments_untouched(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            "# urllib3==1.24.1 is pinned deliberately\nurllib3==1.24.1\n",
            encoding="utf-8",
        )
        diff = DependencyRemediator(tmp_path).generate(_dep_finding()).patch_diff
        assert "-# urllib3" not in diff

    def test_refuses_when_package_absent(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("Flask==0.12.2\n", encoding="utf-8")
        assert DependencyRemediator(tmp_path).generate(_dep_finding()) is None

    def test_refuses_to_escape_the_repo_root(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("urllib3==1.24.1\n", encoding="utf-8")
        f = _dep_finding(file_path="../outside/requirements.txt")
        assert DependencyRemediator(tmp_path).generate(f) is None


class TestPackageJsonBump:
    def test_preserves_the_range_prefix(self, tmp_path):
        (tmp_path / "package.json").write_text(
            json.dumps({"dependencies": {"lodash": "^4.17.11"}}, indent=2),
            encoding="utf-8",
        )
        f = _dep_finding(file_path="package.json", package_name="lodash",
                         installed_version="4.17.11", fixed_version="4.17.21")
        diff = DependencyRemediator(tmp_path).generate(f).patch_diff
        assert "^4.17.21" in diff

    def test_devdependencies_are_covered(self, tmp_path):
        (tmp_path / "package.json").write_text(
            json.dumps({"devDependencies": {"lodash": "4.17.11"}}, indent=2),
            encoding="utf-8",
        )
        f = _dep_finding(file_path="package.json", package_name="lodash",
                         installed_version="4.17.11", fixed_version="4.17.21")
        assert DependencyRemediator(tmp_path).generate(f) is not None


class TestBehaviourGate:
    """A patch that parses and silences the scanner is not a verified patch."""

    def test_no_suite_is_not_success(self, tmp_path):
        result = TestRunner(allow_execution=True).run(tmp_path)
        assert result.outcome is TestOutcome.NO_SUITE
        assert not result.is_evidence_of_success

    def test_execution_is_opt_in(self, tmp_path):
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "test_x.py").write_text("def test_x():\n    assert True\n",
                                                      encoding="utf-8")
        result = TestRunner().run(tmp_path)
        assert result.outcome is TestOutcome.NOT_PERMITTED
        assert not result.is_evidence_of_success

    def test_detection_does_not_execute(self, tmp_path):
        # Detection runs against a suite that would fail loudly if invoked.
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "test_boom.py").write_text(
            "raise SystemExit('should not run')\n", encoding="utf-8"
        )
        suite = TestRunner().detect(tmp_path)
        assert suite is not None and suite.name == "pytest"

    def test_passing_suite_is_evidence(self, tmp_path):
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "test_ok.py").write_text(
            "def test_ok():\n    assert 1 == 1\n", encoding="utf-8"
        )
        result = TestRunner(allow_execution=True, timeout=120).run(tmp_path)
        assert result.outcome is TestOutcome.PASSED
        assert result.is_evidence_of_success

    def test_failing_suite_is_detected(self, tmp_path):
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "test_bad.py").write_text(
            "def test_bad():\n    assert 1 == 2\n", encoding="utf-8"
        )
        result = TestRunner(allow_execution=True, timeout=120).run(tmp_path)
        assert result.outcome is TestOutcome.FAILED
        assert not result.is_evidence_of_success

    def test_npm_placeholder_is_not_a_suite(self, tmp_path):
        (tmp_path / "package.json").write_text(
            json.dumps({"scripts": {"test": 'echo "Error: no test specified" && exit 1'}}),
            encoding="utf-8",
        )
        assert TestRunner().detect(tmp_path) is None
