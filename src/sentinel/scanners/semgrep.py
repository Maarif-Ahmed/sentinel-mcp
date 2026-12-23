"""Optional Semgrep adapter: bundled JavaScript/TypeScript, Python and web-template rule sets."""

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
_SOURCE_EXTENSIONS = {
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py",
    # Templates, scanned in generic mode by semgrep-web.yml.
    ".html", ".htm", ".ejs", ".jinja", ".jinja2", ".j2", ".djhtml", ".hbs",
    ".handlebars", ".mustache",
}
_VENDORED = (
    "vendor", "bower_components", "third_party", "*.min.js",
    "public/plugins", "public/lib", "public/vendor", "static/vendor", "static/lib",
    "wwwroot/lib", "assets/vendor",
)
_RULES_DIR = Path(__file__).parent.parent / "rules"
_DEFAULT_RULES = [
    _RULES_DIR / "semgrep.yml",
    _RULES_DIR / "semgrep-python.yml",
    _RULES_DIR / "semgrep-web.yml",
    _RULES_DIR / "semgrep-js.yml",
]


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

    def _rules_paths(self) -> list[Path]:
        """Rule files to load. SENTINEL_SEMGREP_RULES may name several,
        separated by the platform path separator."""
        configured = os.environ.get("SENTINEL_SEMGREP_RULES", "").strip()
        if not configured:
            return list(_DEFAULT_RULES)
        return [
            Path(part).expanduser().resolve()
            for part in configured.split(os.pathsep)
            if part.strip()
        ]

    def is_available(self) -> bool:
        rules = self._rules_paths()
        return (
            self._executable() is not None
            and bool(rules)
            and all(path.is_file() for path in rules)
        )

    #: Files semgrep skipped in the last whole-repository run. A scan that
    #: skipped files is partial, not clean, so the orchestrator reports these.
    warnings: list[str] = []

    def run(self, repo_path: Path) -> list[RawFinding]:
        # One unparsable file (a minified library, a template with odd syntax)
        # must not discard every finding in the other files.
        self.warnings = []
        return self._run(repo_path, [repo_path], strict=False)

    def run_paths(self, repo_path: Path, paths: list[Path]) -> list[RawFinding]:
        targets = [
            p for p in paths
            if p.suffix.lower() in _SOURCE_EXTENSIONS
            and p.is_file()
        ]
        return self._run(repo_path, targets, strict=True) if targets else []

    def _run(
        self, repo_path: Path, targets: list[Path], strict: bool = True
    ) -> list[RawFinding]:
        exe = self._executable()
        if exe is None:
            raise ScannerNotAvailableError(
                "semgrep is not installed or SENTINEL_SEMGREP_BIN is invalid. "
                "Install it in isolation with: uv tool install semgrep "
                "(or pipx install semgrep)"
            )
        rules = self._rules_paths()
        missing = [str(path) for path in rules if not path.is_file()]
        if missing or not rules:
            raise ScannerNotAvailableError(
                f"Semgrep rules file not found: {', '.join(missing) or '(none configured)'}. "
                "Check SENTINEL_SEMGREP_RULES."
            )
        config_args: list[str] = []
        for path in rules:
            config_args += ["--config", str(path)]
        cmd = [
            exe, "scan", *config_args, "--json", "--metrics", "off",
            "--disable-version-check", "--no-rewrite-rule-ids",
            "--jobs", "2", "--max-target-bytes", "1000000",
            "--exclude", "node_modules", "--exclude", "dist", "--exclude", "build",
            "--exclude", ".venv", "--exclude", "venv", "--exclude", "coverage",
            "--exclude", "__pycache__",
            # Vendored third-party code: advisories in it are the dependency
            # scanner's business, and thousands of library files make a scan
            # time out and report nothing at all.
            *(arg for pattern in _VENDORED for arg in ("--exclude", pattern)),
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
            # A scan that skipped files must not read as a clean one.
            detail = "; ".join(
                str(error.get("message") or error.get("type") or error)[:200]
                for error in errors[:3]
            )
            if strict or not data.get("results"):
                # With nothing to show for the files that did parse, a scan
                # that skipped files cannot be told apart from a clean one.
                # A rescan of one file that could not be read proves nothing.
                raise ScannerExecutionError(f"semgrep reported scan errors: {detail}")
            self.warnings = [
                f"{len(errors)} file(s) skipped by semgrep, results are partial: {detail}"
            ]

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
                message=extra.get("message", "Potential security issue"),
                cwe_id=cwe,
                extra={
                    "technology": metadata.get("technology", []),
                    "category": metadata.get("category", "security"),
                },
            ))
        return findings
