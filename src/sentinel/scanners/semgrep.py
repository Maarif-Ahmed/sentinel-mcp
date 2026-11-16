"""Optional Semgrep adapter for focused JavaScript/TypeScript SAST."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from sentinel.scanners.base import (
    ScannerAdapter,
    ScannerExecutionError,
    ScannerNotAvailableError,
)
from sentinel.schemas import RawFinding

_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
_SOURCE_EXTENSIONS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
_DEFAULT_RULES = Path(__file__).parent.parent / "rules" / "semgrep.yml"


class SemgrepAdapter(ScannerAdapter):
    @property
    def name(self) -> str:
        return "semgrep"

    def _executable(self) -> str | None:
        configured = os.environ.get("SENTINEL_SEMGREP_BIN", "").strip()
        if configured:
            path = Path(configured).expanduser()
            return str(path) if path.is_file() else None
        return shutil.which("semgrep")

    def _rules_path(self) -> Path:
        configured = os.environ.get("SENTINEL_SEMGREP_RULES", "").strip()
        return Path(configured).expanduser().resolve() if configured else _DEFAULT_RULES

    def is_available(self) -> bool:
        return self._executable() is not None and self._rules_path().is_file()

    def run(self, repo_path: Path) -> list[RawFinding]:
        return self._run(repo_path, [repo_path])

    def run_paths(self, repo_path: Path, paths: list[Path]) -> list[RawFinding]:
        targets = [
            p for p in paths
            if p.suffix.lower() in _SOURCE_EXTENSIONS
            and p.is_file()
        ]
        return self._run(repo_path, targets) if targets else []

    def _run(self, repo_path: Path, targets: list[Path]) -> list[RawFinding]:
        exe = self._executable()
        if exe is None:
            raise ScannerNotAvailableError(
                "semgrep is not installed or SENTINEL_SEMGREP_BIN is invalid. "
                "Install it in isolation with: uv tool install semgrep "
                "(or pipx install semgrep)"
            )
        rules = self._rules_path()
        if not rules.is_file():
            raise ScannerNotAvailableError(
                f"Semgrep rules file not found: {rules}. "
                "Check SENTINEL_SEMGREP_RULES."
            )
        cmd = [
            exe, "scan", "--config", str(rules), "--json", "--metrics", "off",
            "--disable-version-check", "--no-rewrite-rule-ids",
            "--jobs", "2", "--max-target-bytes", "1000000",
            "--exclude", "node_modules", "--exclude", "dist", "--exclude", "build",
            "--exclude", ".venv", "--exclude", "venv", "--exclude", "coverage",
            *(str(p) for p in targets),
        ]
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, encoding="utf-8", timeout=180,
                cwd=str(repo_path),
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerExecutionError("semgrep timed out after 180 seconds") from exc
        except FileNotFoundError as exc:
            raise ScannerNotAvailableError("semgrep executable not found") from exc
        if result.returncode != 0:
            raise ScannerExecutionError(
                f"semgrep failed (exit {result.returncode}): {result.stderr[:500]}"
            )
        try:
            data = json.loads(result.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise ScannerExecutionError(f"semgrep returned invalid JSON: {exc}") from exc

        errors = data.get("errors", []) or []
        if errors:
            detail = "; ".join(
                str(error.get("message") or error.get("type") or error)[:200]
                for error in errors[:3]
            )
            raise ScannerExecutionError(f"semgrep reported scan errors: {detail}")

        findings: list[RawFinding] = []
        for item in data.get("results", []):
            extra = item.get("extra", {})
            metadata = extra.get("metadata", {})
            path = Path(item.get("path", ""))
            if not path.is_absolute():
                path = repo_path / path
            path = path.resolve()
            try:
                path.relative_to(repo_path.resolve())
            except ValueError:
                continue
            cwe = metadata.get("cwe")
            if isinstance(cwe, list):
                cwe = next((str(value) for value in cwe if value), None)
            elif cwe is not None:
                cwe = str(cwe)
            confidence = str(metadata.get("confidence", "medium")).lower()
            findings.append(RawFinding(
                scanner="semgrep",
                rule_id=item.get("check_id", "SEMGREP-UNKNOWN"),
                file_path=str(path),
                line_start=int(item.get("start", {}).get("line", 1)),
                line_end=int(item.get("end", {}).get("line", 1)),
                severity=_SEVERITY.get(str(extra.get("severity", "WARNING")).upper(), "medium"),
                confidence=confidence if confidence in {"low", "medium", "high"}
                else "medium",
                message=extra.get("message", "Potential JavaScript security issue"),
                cwe_id=cwe,
                extra={
                    "technology": metadata.get("technology", []),
                    "category": metadata.get("category", "security"),
                },
            ))
        return findings
