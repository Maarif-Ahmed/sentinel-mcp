"""
TestRunner — runs a target repository's own test suite.

This is the behaviour gate for automated remediation. Syntax checking and
rescanning together prove only that a patch parses and that the scanner
stopped reporting it; both pass for a patch that deletes the vulnerable
function outright. Only the project's own tests show the code still does
what it did before.

SECURITY: this is the single place Sentinel executes code from the target
repository. Everything else parses or reads. A test suite can run arbitrary
commands, so execution is opt-in — `TestRunner(allow_execution=True)` — and
callers are expected to surface that to the developer. Never enable it for a
repository the developer has not chosen to run themselves.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

DEFAULT_TIMEOUT = 300

# npm init writes this as a placeholder; it exits non-zero and means
# "no tests", not "tests failed".
_NPM_PLACEHOLDER = "no test specified"


class TestOutcome(str, Enum):
    """Result of a suite run.

    NO_SUITE is deliberately distinct from PASSED. A repository with no
    tests has produced no evidence, and treating absence of failure as
    success is how an unverified patch gets applied.
    """

    __test__ = False  # not a pytest class, despite the name

    PASSED = "passed"
    FAILED = "failed"
    NO_SUITE = "no_suite"
    NOT_PERMITTED = "not_permitted"
    ERROR = "error"
    TIMEOUT = "timeout"


@dataclass
class TestResult:
    outcome: TestOutcome
    command: str
    summary: str
    duration_seconds: float

    @property
    def is_evidence_of_success(self) -> bool:
        """Only a real passing run counts as evidence."""
        return self.outcome is TestOutcome.PASSED


@dataclass
class SuiteSpec:
    """A detected test suite and how to invoke it."""

    name: str
    command: list[str]


class TestRunner:
    """Detects and runs a repository's test suite."""

    __test__ = False  # not a pytest class, despite the name

    def __init__(
        self,
        allow_execution: bool = False,
        timeout: int = DEFAULT_TIMEOUT,
    ) -> None:
        self._allow = allow_execution
        self._timeout = timeout

    # ------------------------------------------------------------------
    # Detection
    # ------------------------------------------------------------------

    def detect(self, repo_root: Path) -> SuiteSpec | None:
        """Return the suite to run, or None when the repo has no tests.

        Detection never executes anything.
        """
        repo_root = Path(repo_root)

        if self._has_pytest_suite(repo_root):
            return SuiteSpec(
                name="pytest",
                command=[sys.executable, "-m", "pytest", "-q", "--no-header"],
            )

        npm_script = self._npm_test_script(repo_root)
        if npm_script is not None:
            npm = shutil.which("npm")
            if npm:
                return SuiteSpec(name="npm", command=[npm, "test", "--silent"])

        return None

    @staticmethod
    def _has_pytest_suite(repo_root: Path) -> bool:
        if (repo_root / "pytest.ini").is_file():
            return True
        for config in ("pyproject.toml", "setup.cfg", "tox.ini"):
            path = repo_root / config
            if path.is_file():
                try:
                    if "[tool.pytest" in path.read_text(encoding="utf-8", errors="replace"):
                        return True
                except OSError:
                    pass
        for directory in ("tests", "test"):
            candidate = repo_root / directory
            if candidate.is_dir() and any(candidate.rglob("test_*.py")):
                return True
        return any(repo_root.glob("test_*.py"))

    @staticmethod
    def _npm_test_script(repo_root: Path) -> str | None:
        manifest = repo_root / "package.json"
        if not manifest.is_file():
            return None
        try:
            data = json.loads(manifest.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            return None
        script = (data.get("scripts") or {}).get("test")
        if not script or _NPM_PLACEHOLDER in script.lower():
            return None
        return script

    # ------------------------------------------------------------------
    # Execution
    # ------------------------------------------------------------------

    def run(self, repo_root: Path) -> TestResult:
        """Run the detected suite in *repo_root*."""
        repo_root = Path(repo_root)

        suite = self.detect(repo_root)
        if suite is None:
            return TestResult(
                outcome=TestOutcome.NO_SUITE,
                command="",
                summary=(
                    "No test suite detected. The patch cannot be shown to "
                    "preserve behaviour."
                ),
                duration_seconds=0.0,
            )

        if not self._allow:
            return TestResult(
                outcome=TestOutcome.NOT_PERMITTED,
                command=" ".join(suite.command),
                summary=(
                    f"A {suite.name} suite was found but execution is disabled. "
                    "Running it executes code from the target repository, so it "
                    "must be enabled explicitly."
                ),
                duration_seconds=0.0,
            )

        started = time.time()
        try:
            completed = subprocess.run(
                suite.command,
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self._timeout,
            )
        except subprocess.TimeoutExpired:
            return TestResult(
                outcome=TestOutcome.TIMEOUT,
                command=" ".join(suite.command),
                summary=f"{suite.name} exceeded {self._timeout}s and was stopped.",
                duration_seconds=time.time() - started,
            )
        except (OSError, ValueError) as exc:
            return TestResult(
                outcome=TestOutcome.ERROR,
                command=" ".join(suite.command),
                summary=f"Could not run {suite.name}: {exc}",
                duration_seconds=time.time() - started,
            )

        duration = time.time() - started
        outcome = TestOutcome.PASSED if completed.returncode == 0 else TestOutcome.FAILED
        return TestResult(
            outcome=outcome,
            command=" ".join(suite.command),
            summary=_summarise(completed.stdout, completed.stderr, completed.returncode),
            duration_seconds=duration,
        )


def _summarise(stdout: str, stderr: str, returncode: int) -> str:
    """Pull the informative tail out of a test run."""
    text = (stdout or "") + (stderr or "")
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if not lines:
        return f"exit code {returncode}, no output"

    # pytest's final line is already a summary ("5 passed in 1.2s").
    for line in reversed(lines[-10:]):
        if "passed" in line or "failed" in line or "error" in line.lower():
            return line[:300]
    return lines[-1][:300]
