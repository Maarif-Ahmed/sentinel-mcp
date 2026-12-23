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


class TestMajorVersionBoundary:
    def test_same_major_only_skips_a_fix_on_a_later_major(self):
        assert select_fixed_version("2.6.0", "1.24.1", same_major_only=True) is None

    def test_same_major_only_still_picks_the_right_branch(self):
        # Two branches are named; only the one on the installed major counts.
        assert select_fixed_version("2.0.6, 1.26.17", "1.24.1", same_major_only=True) == "1.26.17"

    def test_without_the_flag_a_later_major_is_acceptable(self):
        assert select_fixed_version("2.6.0", "1.24.1") == "2.6.0"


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
                         fixed_version="1.1")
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


def _urllib3(cve: str, fixed: str) -> SecurityFinding:
    return SecurityFinding(
        canonical_id=cve, scanner="trivy", rule_id=cve, file_path="requirements.txt",
        line_start=1, line_end=1, severity="high", confidence="high",
        message=f"urllib3@1.24.1 has {cve} (severity: HIGH). Fixed in: {fixed}",
        package_name="urllib3", installed_version="1.24.1", fixed_version=fixed,
    )


def _apply(repo, proposal) -> str:
    from sentinel.verification import _apply_single_file_diff

    path = repo / "requirements.txt"
    patched = _apply_single_file_diff(
        path.read_text(encoding="utf-8"), proposal.patch_diff, "requirements.txt"
    )
    path.write_text(patched, encoding="utf-8")
    return patched


class TestAdvisoriesAreResolvedTogether:
    """One package routinely carries several advisories with different fixed
    versions. Fixing them one at a time from each finding's recorded installed
    version silently re-introduced a CVE the previous fix had resolved."""

    def test_a_later_fix_never_moves_a_pin_backwards(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            "Flask==0.12.2\nurllib3==1.24.1\nrequests==2.19.1\n", encoding="utf-8"
        )
        rem = DependencyRemediator(tmp_path)

        first = rem.generate(_urllib3("CVE-A", "2.6.0"), allow_major=True)
        assert _apply(tmp_path, first).count("urllib3==2.6.0") == 1

        # Its minimal fix is on the 1.x line, which is now behind the file.
        assert rem.generate(_urllib3("CVE-B", "1.26.17"), allow_major=True) is None
        assert "urllib3==2.6.0" in (tmp_path / "requirements.txt").read_text(encoding="utf-8")

    def test_siblings_widen_the_target_within_the_current_major(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("urllib3==1.24.1\n", encoding="utf-8")
        a, b = _urllib3("CVE-A", "2.6.0"), _urllib3("CVE-B", "1.26.17")
        c = _urllib3("CVE-C", "1.24.2")

        proposal = DependencyRemediator(tmp_path).generate(c, siblings=[a, b, c])

        # CVE-B and CVE-C are resolved by one bump to 1.26.17; CVE-A is fixed
        # only on 2.x, so it is reported rather than applied.
        assert "+urllib3==1.26.17" in proposal.patch_diff
        assert "2 advisories" in proposal.rationale
        assert "fixed only on a later major version" in proposal.rationale

    def test_allowing_major_upgrades_resolves_everything_in_one_bump(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("urllib3==1.24.1\n", encoding="utf-8")
        a, b = _urllib3("CVE-A", "2.6.0"), _urllib3("CVE-B", "1.26.17")

        proposal = DependencyRemediator(tmp_path).generate(
            b, siblings=[a, b], allow_major=True
        )

        assert "+urllib3==2.6.0" in proposal.patch_diff
        assert "2 advisories" in proposal.rationale
        assert "crosses a major version" in proposal.rationale

    def test_a_major_only_fix_is_not_proposed_by_default(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("urllib3==1.24.1\n", encoding="utf-8")
        only_on_two = _urllib3("CVE-A", "2.6.0")

        assert DependencyRemediator(tmp_path).generate(only_on_two) is None

    def test_the_major_upgrade_is_shown_for_review_but_never_autonomous(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("urllib3==1.24.1\n", encoding="utf-8")
        shown = DependencyRemediator(tmp_path).generate_major_for_review(
            _urllib3("CVE-A", "2.6.0")
        )

        assert "+urllib3==2.6.0" in shown.patch_diff
        assert shown.generated_by == "advisory_database_major"
        assert shown.requires_developer_action is True
        assert not shown.is_deterministic

    def test_plan_makes_one_group_per_package(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            "urllib3==1.24.1\nrequests==2.19.1\n", encoding="utf-8"
        )
        requests_cve = SecurityFinding(
            canonical_id="r1", scanner="trivy", rule_id="CVE-R", file_path="requirements.txt",
            line_start=1, line_end=1, severity="high", confidence="high",
            message="requests@2.19.1 has CVE-R (severity: HIGH). Fixed in: 2.20.0",
            package_name="requests", installed_version="2.19.1", fixed_version="2.20.0",
        )
        findings = [_urllib3("CVE-A", "2.6.0"), _urllib3("CVE-B", "1.26.17"),
                    _urllib3("CVE-C", "1.24.2"), requests_cve]

        groups = DependencyRemediator(tmp_path).plan(findings)

        by_package = {g.package: g for g in groups}
        assert set(by_package) == {"urllib3", "requests"}
        # CVE-A is fixed only on 2.x, so it is set aside rather than applied.
        assert by_package["urllib3"].target == "1.26.17"
        assert by_package["urllib3"].advisory_ids == ["CVE-B", "CVE-C"]
        assert by_package["urllib3"].blocked_ids == ["CVE-A"]
        assert by_package["urllib3"].blocked_target == "2.6.0"
        assert by_package["requests"].target == "2.20.0"
        assert by_package["requests"].blocked == []

    def test_plan_with_major_upgrades_allowed_is_one_group_per_package(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("urllib3==1.24.1\n", encoding="utf-8")
        findings = [_urllib3("CVE-A", "2.6.0"), _urllib3("CVE-B", "1.26.17"),
                    _urllib3("CVE-C", "1.24.2")]

        (group,) = DependencyRemediator(tmp_path).plan(findings, allow_major=True)

        assert group.target == "2.6.0"
        assert group.advisory_ids == ["CVE-A", "CVE-B", "CVE-C"]
        assert group.blocked == []

    def test_a_package_that_only_a_major_upgrade_fixes_is_reported_not_dropped(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("urllib3==1.24.1\n", encoding="utf-8")

        (group,) = DependencyRemediator(tmp_path).plan([_urllib3("CVE-A", "2.6.0")])

        assert group.target is None
        assert group.blocked_ids == ["CVE-A"]
        assert group.blocked_target == "2.6.0"

    def test_already_fixed_pin_yields_no_proposal(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("urllib3==2.6.0\n", encoding="utf-8")
        assert DependencyRemediator(tmp_path).generate(
            _urllib3("CVE-A", "2.6.0"), allow_major=True
        ) is None


class TestPatchKeepsTheFilesTrailingNewline:
    """Stripping the diff's final newline made the last '+' line apply without
    one, so a patch changing a file's last line removed the file's own."""

    def test_changing_the_last_line_keeps_the_final_newline(self, tmp_path):
        (tmp_path / "requirements.txt").write_text(
            "Flask==0.12.2\nurllib3==1.24.1\n", encoding="utf-8"
        )
        proposal = DependencyRemediator(tmp_path).generate(_urllib3("CVE-A", "1.24.2"))

        assert proposal.patch_diff.endswith("\n")
        assert _apply(tmp_path, proposal) == "Flask==0.12.2\nurllib3==1.24.2\n"

    def test_a_second_patch_applies_cleanly_after_the_first(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("urllib3==1.24.1\n", encoding="utf-8")
        rem = DependencyRemediator(tmp_path)
        _apply(tmp_path, rem.generate(_urllib3("CVE-A", "1.24.2")))
        # Would have raised "removed line does not match" when the first
        # patch had eaten the newline.
        _apply(tmp_path, rem.generate(_urllib3("CVE-B", "1.25.9")))
        assert (tmp_path / "requirements.txt").read_text(encoding="utf-8") == "urllib3==1.25.9\n"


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
