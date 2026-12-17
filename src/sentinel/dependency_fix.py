"""
DependencyRemediator — deterministic fixes for advisory-database findings.

A dependency CVE carries its own remedy: the advisory names the version that
resolves it. Rewriting a pinned version is a mechanical edit with one correct
answer, so no language model is involved and nothing has to be inferred.

This is the class of finding that can be remediated automatically with
evidence. Patches for logic flaws cannot: a model asked for a minimal fix was
measured inventing 5-8 identifiers per patch that appear nowhere in the source
file, and the structural checks scored those outputs identically to correct
ones. Those stay proposals for a developer to read.

Supported manifests:
  requirements.txt  — pinned with ==, >=, ~= (extras and markers preserved)
  package.json      — dependencies / devDependencies (range prefix preserved)
"""

from __future__ import annotations

import difflib
import json
import re
from pathlib import Path

from sentinel.schemas import RemediationProposal, SecurityFinding

_REQUIREMENTS_NAMES = {"requirements.txt", "requirements-dev.txt", "requirements_dev.txt"}
_PACKAGE_JSON = "package.json"

# name, optional [extras], operator, version, trailing markers/comments
_REQ_LINE = re.compile(
    r"^(?P<lead>\s*)"
    r"(?P<name>[A-Za-z0-9._-]+)"
    r"(?P<extras>\[[^\]]*\])?"
    r"(?P<pre>\s*)"
    r"(?P<op>==|>=|~=)"
    r"(?P<post>\s*)"
    r"(?P<version>[^\s;#]+)"
    r"(?P<tail>.*)$"
)

_NPM_PREFIX = re.compile(r"^(?P<prefix>[\^~>=<\s]*)(?P<version>.+)$")

# Trivy writes the coordinates into the message as well as the structured
# fields: "PyYAML@3.13 has CVE-2017-18342 (severity: CRITICAL). Fixed in: 5.1".
# Findings recorded before those fields existed still carry this, so parsing
# it keeps historical scan data remediable.
_MESSAGE_COORDS = re.compile(
    r"^(?P<pkg>[^\s@]+)@(?P<installed>\S+)\s+has\s+\S+"
    r".*?Fixed in:\s*(?P<fixed>.+?)\s*$",
    re.DOTALL,
)


def coordinates(finding: SecurityFinding) -> tuple[str, str, str] | None:
    """Return (package, installed, fixed) from fields, else from the message."""
    if finding.package_name and finding.fixed_version:
        return (
            finding.package_name,
            finding.installed_version or "",
            finding.fixed_version,
        )
    match = _MESSAGE_COORDS.match(finding.message or "")
    if not match:
        return None
    return match.group("pkg"), match.group("installed"), match.group("fixed")


def _canonical(name: str) -> str:
    """PEP 503 normalisation: Flask, flask and FLASK are one package."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _version_key(version: str) -> tuple[int, ...]:
    """Numeric sort key. Enough to order release versions sensibly."""
    return tuple(int(n) for n in re.findall(r"\d+", version)[:4])


def select_fixed_version(fixed_field: str, installed: str | None) -> str | None:
    """Choose the smallest advisory version that is still an upgrade.

    Trivy may name several, as in "2.0.6, 1.26.17". Taking the newest would
    jump urllib3 1.24.1 across a major version when 1.26.17 also resolves the
    advisory; the smallest valid upgrade is the least disruptive fix.
    """
    candidates = [v.strip() for v in (fixed_field or "").split(",") if v.strip()]
    if not candidates:
        return None
    if not installed:
        return min(candidates, key=_version_key)

    current = _version_key(installed)
    upgrades = [v for v in candidates if _version_key(v) > current]
    if not upgrades:
        return None
    return min(upgrades, key=_version_key)


class DependencyRemediator:
    """Produces version-bump patches from advisory metadata."""

    def __init__(self, repo_root: Path) -> None:
        self._repo_root = Path(repo_root).resolve()

    # ------------------------------------------------------------------

    def can_remediate(self, finding: SecurityFinding) -> bool:
        """True when this finding is a mechanical version bump."""
        if finding.scanner != "trivy":
            return False
        if not self._manifest_kind(finding.file_path):
            return False
        coords = coordinates(finding)
        if coords is None:
            return False
        _package, installed, fixed = coords
        return select_fixed_version(fixed, installed) is not None

    @staticmethod
    def _manifest_kind(file_path: str) -> str | None:
        name = Path(file_path).name.lower()
        if name in _REQUIREMENTS_NAMES:
            return "requirements"
        if name == _PACKAGE_JSON:
            return "package_json"
        return None

    # ------------------------------------------------------------------

    def generate(self, finding: SecurityFinding) -> RemediationProposal | None:
        """Return a version-bump proposal, or None when not applicable."""
        if not self.can_remediate(finding):
            return None

        package, installed, fixed = coordinates(finding)  # type: ignore[misc]
        target = select_fixed_version(fixed, installed)
        path = (self._repo_root / finding.file_path).resolve()
        try:
            path.relative_to(self._repo_root)
            original = path.read_text(encoding="utf-8")
        except (ValueError, OSError):
            return None

        kind = self._manifest_kind(finding.file_path)
        if kind == "requirements":
            patched = self._bump_requirements(original, package, target)
        else:
            patched = self._bump_package_json(original, package, target)

        if patched is None or patched == original:
            return None

        diff = "".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                patched.splitlines(keepends=True),
                fromfile=f"a/{finding.file_path}",
                tofile=f"b/{finding.file_path}",
                n=3,
            )
        ).strip()
        if not diff:
            return None

        return RemediationProposal(
            finding_id=finding.id,
            patch_diff=diff,
            rationale=(
                f"{package} {installed} is affected by {finding.rule_id}. "
                f"The advisory names {target} as fixed; this is a version bump "
                f"with no inferred content."
            ),
            generated_by="advisory_database",
            confidence_score=1.0,
        )

    # ------------------------------------------------------------------

    @staticmethod
    def _bump_requirements(source: str, package: str, target: str) -> str | None:
        wanted = _canonical(package)
        out: list[str] = []
        changed = False

        for line in source.splitlines(keepends=True):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                out.append(line)
                continue

            match = _REQ_LINE.match(line.rstrip("\r\n"))
            if not match or _canonical(match.group("name")) != wanted:
                out.append(line)
                continue

            newline = line[len(line.rstrip("\r\n")):]
            out.append(
                f"{match.group('lead')}{match.group('name')}"
                f"{match.group('extras') or ''}{match.group('pre')}"
                f"{match.group('op')}{match.group('post')}{target}"
                f"{match.group('tail')}{newline}"
            )
            changed = True

        return "".join(out) if changed else None

    @staticmethod
    def _bump_package_json(source: str, package: str, target: str) -> str | None:
        try:
            data = json.loads(source)
        except json.JSONDecodeError:
            return None

        patched = source
        changed = False
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            current = (data.get(section) or {}).get(package)
            if not isinstance(current, str):
                continue
            match = _NPM_PREFIX.match(current)
            prefix = match.group("prefix") if match else ""
            replacement = f"{prefix}{target}"
            if replacement == current:
                continue

            # Edit the text rather than re-serialising, so formatting,
            # key order and indentation of the rest of the file survive.
            needle = f'"{package}": "{current}"'
            if needle in patched:
                patched = patched.replace(needle, f'"{package}": "{replacement}"', 1)
                changed = True

        return patched if changed else None
