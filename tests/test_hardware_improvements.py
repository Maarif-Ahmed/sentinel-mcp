"""Regression coverage for the hardware-bounded architecture changes."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sentinel.llm.router import (
    TASK_EXPLAIN,
    TASK_FALLBACK,
    TASK_PATCH,
    ModelRouter,
)
from sentinel.orchestrator import EnrichedFinding, ScanOrchestrator
from sentinel.ranker import RuleBasedRanker
from sentinel.remediation import PatchGenerator
from sentinel.scanners.base import ScannerAdapter, ScannerExecutionError
from sentinel.scanners.semgrep import SemgrepAdapter
from sentinel.schemas import ContextAnnotation, RawFinding, SecurityFinding
from sentinel.verification import ProposalValidator


def _finding(path: str = "app.py", **changes) -> SecurityFinding:
    values = dict(
        canonical_id=SecurityFinding.make_canonical_id(path, 1, "CWE-89"),
        scanner="bandit",
        rule_id="B608",
        file_path=path,
        line_start=1,
        line_end=1,
        severity="high",
        confidence="high",
        cwe_id="CWE-89",
        message="SQL injection",
    )
    values.update(changes)
    return SecurityFinding(**values)


def test_router_uses_one_small_model_for_generative_tasks():
    router = ModelRouter()
    assert router.model_for(TASK_EXPLAIN) == "qwen2.5-coder:3b"
    assert router.model_for(TASK_PATCH) == router.model_for(TASK_FALLBACK)


def test_proposal_validator_applies_in_temporary_copy(tmp_path: Path):
    (tmp_path / "app.py").write_text("debug=True\n", encoding="utf-8")
    finding = _finding(cwe_id="CWE-94", rule_id="B201")
    diff = "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-debug=True\n+debug=False\n"
    result = ProposalValidator(tmp_path).validate(diff, finding)
    assert result["applies_cleanly"] is True
    assert result["syntax_valid"] is True
    assert result["target_repository_modified"] is False
    assert (tmp_path / "app.py").read_text(encoding="utf-8") == "debug=True\n"


def test_proposal_validator_rejects_wrong_target(tmp_path: Path):
    (tmp_path / "app.py").write_text("debug=True\n", encoding="utf-8")
    diff = "--- a/other.py\n+++ b/other.py\n@@ -1 +1 @@\n-x\n+y\n"
    result = ProposalValidator(tmp_path).validate(diff, _finding())
    assert result["applies_cleanly"] is False


def test_flask_debug_fix_is_rule_based(tmp_path: Path):
    (tmp_path / "app.py").write_text("app.run(debug=True)\n", encoding="utf-8")
    finding = _finding(cwe_id="CWE-94", rule_id="B201")
    proposal = PatchGenerator(object(), tmp_path).generate(finding, None)  # type: ignore[arg-type]
    assert proposal.generated_by == "rule_based"
    assert "debug=False" in proposal.patch_diff


def test_ranker_deprioritizes_dev_and_test_findings():
    ranker = RuleBasedRanker()
    context = ContextAnnotation(route_path=None)
    production = ranker.rank(_finding(), context)
    dev_test = ranker.rank(
        _finding(path="tests/app.py", scanner="trivy", is_dev_dependency=True),
        context,
    )
    regular_dependency = ranker.rank(_finding(scanner="trivy"), context)
    assert dev_test.score < regular_dependency.score
    assert dev_test.feature_breakdown["dev_dependency_penalty"] > 0
    assert dev_test.feature_breakdown["test_path_penalty"] > 0
    assert production.score <= 1.0


class _IncrementalScanner(ScannerAdapter):
    def __init__(self) -> None:
        self.paths: list[Path] = []

    @property
    def name(self) -> str:
        return "bandit"

    def is_available(self) -> bool:
        return True

    def run(self, repo_path: Path) -> list[RawFinding]:
        raise AssertionError("incremental scan must not call full run")

    def run_paths(self, repo_path: Path, paths: list[Path]) -> list[RawFinding]:
        self.paths = paths
        return [RawFinding(
            scanner="bandit", rule_id="B608", file_path=str(paths[0]),
            line_start=1, line_end=1, severity="high", confidence="high",
            message="SQL injection", cwe_id="CWE-89",
        )]


def test_incremental_scan_targets_changed_python_file(tmp_path: Path):
    changed = tmp_path / "app.py"
    changed.write_text("query = f'SELECT {value}'\n", encoding="utf-8")
    scanner = _IncrementalScanner()
    orchestrator = ScanOrchestrator(scanners=[scanner])
    findings, errors = orchestrator.scan_incremental(tmp_path, [changed], [])
    assert errors == []
    assert scanner.paths == [changed.resolve()]
    assert len(findings) == 1


def test_semgrep_adapter_parses_bundled_rule_output(tmp_path: Path, monkeypatch):
    from sentinel.scanners import semgrep as semgrep_module

    payload = {"results": [{
        "check_id": "sentinel.js.eval",
        "path": "app.js",
        "start": {"line": 3},
        "end": {"line": 3},
        "extra": {
            "severity": "ERROR",
            "message": "Dynamic code evaluation",
            "metadata": {"cwe": ["CWE-94"], "confidence": "high"},
        },
    }]}
    monkeypatch.setattr(semgrep_module.shutil, "which", lambda _: "semgrep")
    monkeypatch.setattr(
        semgrep_module.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout=json.dumps(payload), stderr=""
        ),
    )
    findings = SemgrepAdapter().run(tmp_path)
    assert len(findings) == 1
    assert findings[0].scanner == "semgrep"
    assert findings[0].cwe_id == "CWE-94"


def test_semgrep_adapter_uses_bounded_local_scan_flags(tmp_path: Path, monkeypatch):
    from sentinel.scanners import semgrep as semgrep_module

    captured = {}
    monkeypatch.setattr(semgrep_module.shutil, "which", lambda _: "semgrep")

    def _run(command, **kwargs):
        captured["command"] = command
        return SimpleNamespace(returncode=0, stdout='{"results": [], "errors": []}', stderr="")

    monkeypatch.setattr(semgrep_module.subprocess, "run", _run)
    SemgrepAdapter().run(tmp_path)
    command = captured["command"]
    assert command[0:2] == ["semgrep", "scan"]
    assert command[command.index("--jobs") + 1] == "2"
    assert "--metrics" in command and "off" in command
    assert "--no-rewrite-rule-ids" in command


def test_semgrep_adapter_rejects_partial_scan_errors(tmp_path: Path, monkeypatch):
    from sentinel.scanners import semgrep as semgrep_module

    monkeypatch.setattr(semgrep_module.shutil, "which", lambda _: "semgrep")
    monkeypatch.setattr(
        semgrep_module.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout='{"results": [], "errors": [{"message": "parse failed"}]}',
            stderr="",
        ),
    )
    with pytest.raises(ScannerExecutionError, match="parse failed"):
        SemgrepAdapter().run(tmp_path)


def test_semgrep_adapter_keeps_findings_when_some_files_were_skipped(tmp_path: Path, monkeypatch):
    from sentinel.scanners import semgrep as semgrep_module

    monkeypatch.setattr(semgrep_module.shutil, "which", lambda _: "semgrep")
    hit = {
        "check_id": "sentinel.js.hardcoded-secret-key", "path": str(tmp_path / "a.js"),
        "start": {"line": 1}, "end": {"line": 1},
        "extra": {"severity": "WARNING", "message": "m", "metadata": {"cwe": ["CWE-321"]}},
    }
    (tmp_path / "a.js").write_text("x\n", encoding="utf-8")
    import json as _json

    monkeypatch.setattr(
        semgrep_module.subprocess, "run",
        lambda *a, **k: SimpleNamespace(
            returncode=0,
            stdout=_json.dumps({"results": [hit], "errors": [{"message": "parse failed"}]}),
            stderr="",
        ),
    )
    adapter = SemgrepAdapter()
    assert len(adapter.run(tmp_path)) == 1
    assert "partial" in adapter.warnings[0]


class _UnavailableScanner(ScannerAdapter):
    @property
    def name(self) -> str:
        return "semgrep"

    def is_available(self) -> bool:
        return False

    def run(self, repo_path: Path) -> list[RawFinding]:
        return []


def test_incremental_scan_retains_findings_when_scanner_is_unavailable(tmp_path: Path):
    changed = tmp_path / "app.js"
    changed.write_text("eval(input)\n", encoding="utf-8")
    finding = _finding(
        path="app.js", scanner="semgrep", rule_id="sentinel.js.dynamic-code-execution",
        cwe_id="CWE-94",
    )
    context = ContextAnnotation(route_path=None)
    previous = EnrichedFinding(finding, context, RuleBasedRanker().rank(finding, context))
    findings, errors = ScanOrchestrator(scanners=[_UnavailableScanner()]).scan_incremental(
        tmp_path, [changed], [previous]
    )
    assert findings[0].finding.id == finding.id
    assert errors == [{"scanner": "semgrep", "status": "unavailable"}]


def test_unknown_scanner_name_is_rejected():
    with pytest.raises(ValueError, match="Unknown scanners"):
        ScanOrchestrator(scanners=[_UnavailableScanner()]).scan_with_diagnostics(
            Path.cwd(), ["not-a-scanner"]
        )


def test_explicit_unavailable_scanner_marks_scan_incomplete(tmp_path: Path, monkeypatch):
    from sentinel import server

    class _UnavailableOrchestrator:
        def scan_with_diagnostics(self, repo_path, scanners):
            return [], [{"scanner": "semgrep", "status": "unavailable"}]

    monkeypatch.setenv("SENTINEL_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.setattr(server, "_orchestrator", _UnavailableOrchestrator())
    monkeypatch.setattr(server, "_log", lambda *args, **kwargs: None)
    result = server.scan_repository(str(tmp_path), ["semgrep"])
    assert result["complete"] is False


def test_finding_id_cannot_cross_repository(tmp_path: Path, monkeypatch):
    from sentinel import server

    repo_a = tmp_path / "a"
    repo_b = tmp_path / "b"
    repo_a.mkdir()
    repo_b.mkdir()
    monkeypatch.setenv("SENTINEL_ALLOWED_ROOTS", str(tmp_path))
    finding_id = "finding-from-a"
    monkeypatch.setitem(server._findings_by_id, finding_id, (str(repo_a.resolve()), object()))

    with pytest.raises(ValueError, match="different repository"):
        server.explain_finding(finding_id, str(repo_b.resolve()))


def test_scan_ids_are_unique_uuids(tmp_path: Path, monkeypatch):
    from uuid import UUID

    from sentinel import server

    class _EmptyOrchestrator:
        def scan_with_diagnostics(self, repo_path, scanners):
            return [], []

    monkeypatch.setenv("SENTINEL_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.setattr(server, "_orchestrator", _EmptyOrchestrator())
    monkeypatch.setattr(server, "_log", lambda *args, **kwargs: None)
    first = server.scan_repository(str(tmp_path))
    second = server.scan_repository(str(tmp_path))
    assert first["scan_id"] != second["scan_id"]
    UUID(first["scan_id"])
