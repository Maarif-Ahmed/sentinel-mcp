"""
End to end: real Trivy, real scan, real test suite, real file writes.

Everything the unit tests cover separately is exercised together here — the
grouping, the baseline check, the per-package apply with the project's own
tests as the gate, and the post-condition rescan. It is the closest thing to
the tool as a developer would use it, so it needs the real scanner and skips
where Trivy (or its advisory database) is unavailable.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from sentinel import server
from sentinel.scanners.trivy import TrivyAdapter

pytestmark = pytest.mark.skipif(
    not TrivyAdapter().is_available(), reason="trivy is not installed"
)

# Chosen because each carries several advisories with different fixed versions.
_REQUIREMENTS = "PyYAML==3.13\nurllib3==1.24.1\nrequests==2.19.1\n"
_PASSING_TEST = "def test_ok():\n    assert True\n"
_FAILING_TEST = "def test_broken():\n    assert False\n"


@pytest.fixture
def repo(monkeypatch):
    """A scratch repository inside the project tree.

    Not pytest's tmp_path: scanner runs under the Temp directory were an
    order of magnitude slower on the development machine. The project tree may
    sit outside the default allowed root (the home directory), so it is
    allowed explicitly, as a user would have to.
    """
    root = Path(__file__).resolve().parent.parent / "_e2e_repo"
    monkeypatch.setenv("SENTINEL_ALLOWED_ROOTS", str(root.parent))
    shutil.rmtree(root, ignore_errors=True)
    (root / "tests").mkdir(parents=True)
    (root / "requirements.txt").write_text(_REQUIREMENTS, encoding="utf-8")
    (root / "tests" / "test_app.py").write_text(_PASSING_TEST, encoding="utf-8")
    server._scan_results.clear()
    server._findings_by_id.clear()
    try:
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)
        server._scan_results.clear()
        server._findings_by_id.clear()


def _pins(repo: Path) -> dict[str, str]:
    pins = {}
    for line in (repo / "requirements.txt").read_text(encoding="utf-8").splitlines():
        if "==" in line:
            name, version = line.split("==")
            pins[name.strip().lower()] = version.strip()
    return pins


def _scan(repo: Path) -> dict:
    return server.scan_repository(str(repo), ["trivy"])


def _major(version: str) -> int:
    return int(version.split(".")[0])


def test_by_default_a_bump_never_crosses_a_major_version(repo):
    scanned = _scan(repo)
    assert scanned["finding_count"] > 10, "fixture should carry many advisories"
    before = _pins(repo)

    result = server.remediate_dependencies(str(repo))

    assert result["applied"] >= 1
    assert result["reverted"] == 0
    after = _pins(repo)
    for package, version in after.items():
        assert _major(version) == _major(before[package]), (
            f"{package} crossed a major version: {before[package]} -> {version}"
        )

    # What was left alone is named, with the version that would resolve it.
    blocked = result["blocked_by_major_upgrade"]
    assert blocked, "PyYAML 3.x and urllib3 1.x have advisories fixed only on 2.x+"
    assert all(item["requires"] for item in blocked)

    # The scanner, not the tool, says what remains, and it is exactly what the
    # tool declined to apply: nothing was missed, nothing silently over-applied.
    declined = {a for item in blocked for a in item["advisories"]}
    assert set(result["remaining_advisories"]) == declined


def test_allowing_major_upgrades_resolves_every_advisory_in_one_bump_per_package(repo):
    scanned = _scan(repo)
    before = _pins(repo)

    result = server.remediate_dependencies(str(repo), allow_major_upgrades=True)

    assert result["applied"] >= 2
    assert result["reverted"] == 0
    assert result["repository_changed"] is True
    assert result["blocked_by_major_upgrade"] == []
    # Fewer patches than advisories: seven CVEs against urllib3 are one bump.
    assert len(result["groups"]) < scanned["finding_count"]

    after = _pins(repo)
    for package in ("pyyaml", "urllib3", "requests"):
        assert tuple(map(int, after[package].split("."))) > tuple(
            map(int, before[package].split("."))
        ), f"{package} was not upgraded"
    assert result["remaining_advisories"] == []


def test_a_second_pass_changes_nothing(repo):
    _scan(repo)
    server.remediate_dependencies(str(repo))
    settled = (repo / "requirements.txt").read_text(encoding="utf-8")

    server._scan_results.clear()
    _scan(repo)  # fresh scan of the already-upgraded manifest
    second = server.remediate_dependencies(str(repo))

    assert second["repository_changed"] is False
    assert (repo / "requirements.txt").read_text(encoding="utf-8") == settled


def test_nothing_is_applied_when_the_suite_already_fails(repo):
    (repo / "tests" / "test_app.py").write_text(_FAILING_TEST, encoding="utf-8")
    _scan(repo)

    result = server.remediate_dependencies(str(repo))

    assert result["repository_changed"] is False
    assert result["applied"] == 0
    assert "not passing before any change" in result["detail"]
    assert (repo / "requirements.txt").read_text(encoding="utf-8") == _REQUIREMENTS


def test_a_repository_without_tests_is_refused_by_default(repo):
    shutil.rmtree(repo / "tests")
    _scan(repo)

    refused = server.remediate_dependencies(str(repo))

    assert refused["repository_changed"] is False
    assert "No test suite" in refused["detail"]
    assert (repo / "requirements.txt").read_text(encoding="utf-8") == _REQUIREMENTS


def test_accepting_no_tests_is_explicit(repo):
    shutil.rmtree(repo / "tests")
    _scan(repo)

    accepted = server.remediate_dependencies(str(repo), require_tests=False)

    assert accepted["repository_changed"] is True
    assert accepted["reverted"] == 0


def test_requires_a_prior_scan(repo):
    with pytest.raises(ValueError, match="scan_repository"):
        server.remediate_dependencies(str(repo))
