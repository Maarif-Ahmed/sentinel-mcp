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
from dataclasses import dataclass, field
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


def _major(version: str) -> int | None:
    key = _version_key(version)
    return key[0] if key else None


def select_fixed_version(
    fixed_field: str,
    installed: str | None,
    *,
    same_major_only: bool = False,
) -> str | None:
    """Choose the smallest advisory version that is still an upgrade.

    Trivy may name several, as in "2.0.6, 1.26.17". Taking the newest would
    jump urllib3 1.24.1 across a major version when 1.26.17 also resolves the
    advisory; the smallest valid upgrade is the least disruptive fix.

    With *same_major_only*, an advisory whose only fixes are on a later major
    version has no answer (None). A major upgrade can change an API, and the
    project's tests are the only check on that, so it is a separate decision.
    """
    candidates = [v.strip() for v in (fixed_field or "").split(",") if v.strip()]
    if not candidates:
        return None
    if not installed:
        return min(candidates, key=_version_key)

    current = _version_key(installed)
    upgrades = [v for v in candidates if _version_key(v) > current]
    if same_major_only:
        upgrades = [v for v in upgrades if _major(v) == _major(installed)]
    if not upgrades:
        return None
    return min(upgrades, key=_version_key)


@dataclass
class RemediationGroup:
    """All advisories against one package in one manifest, fixed together.

    *members* are the advisories the target resolves. *blocked* are those that
    can only be resolved by crossing a major version, with the version that
    would do it in *blocked_target*; they are reported, not applied, unless
    major upgrades were explicitly allowed.
    """

    file_path: str
    package: str
    target: str | None
    members: list[SecurityFinding]
    blocked: list[SecurityFinding] = field(default_factory=list)
    blocked_target: str | None = None

    @property
    def representative(self) -> SecurityFinding:
        return (self.members or self.blocked)[0]

    @property
    def advisory_ids(self) -> list[str]:
        return sorted({f.rule_id for f in self.members})

    @property
    def blocked_ids(self) -> list[str]:
        return sorted({f.rule_id for f in self.blocked})


def _current_requirement_pin(source: str, package: str) -> str | None:
    wanted = _canonical(package)
    for line in source.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        match = _REQ_LINE.match(line)
        if match and _canonical(match.group("name")) == wanted:
            return match.group("version")
    return None


def _current_package_json_pin(source: str, package: str) -> str | None:
    try:
        data = json.loads(source)
    except json.JSONDecodeError:
        return None
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        current = (data.get(section) or {}).get(package)
        if isinstance(current, str):
            match = _NPM_PREFIX.match(current)
            return match.group("version") if match else current
    return None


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

    # ------------------------------------------------------------------
    # Grouping
    #
    # One package routinely carries several advisories with different fixed
    # versions — urllib3 1.24.1 had seven. Fixing each in turn from its own
    # recorded installed version is wrong twice over: the second fix computes
    # its target from a version that is no longer in the file, and can rewrite
    # 2.6.0 back to 1.26.17, silently re-introducing the CVE the first fix
    # resolved. So the target is chosen once per package, across all of its
    # advisories, and a pin is never moved backwards.
    # ------------------------------------------------------------------

    def plan(
        self,
        findings: list[SecurityFinding],
        *,
        allow_major: bool = False,
    ) -> list["RemediationGroup"]:
        """Group remediable findings by (manifest, package), one fix each.

        Advisories that are only fixed on a later major version are kept apart
        in the group's *blocked* list unless *allow_major* is set.
        """
        grouped: dict[tuple[str, str], list[SecurityFinding]] = {}
        for finding in findings:
            if not self.can_remediate(finding):
                continue
            package, _installed, _fixed = coordinates(finding)  # type: ignore[misc]
            key = (finding.file_path, _canonical(package))
            grouped.setdefault(key, []).append(finding)

        groups: list[RemediationGroup] = []
        for (file_path, _name), found in sorted(grouped.items()):
            resolvable, blocked = self._partition(found, allow_major)
            target = (
                max((v for _f, v in resolvable), key=_version_key)
                if resolvable else None
            )
            if target is None and not blocked:
                continue

            blocked_target = None
            if blocked:
                needed = [
                    select_fixed_version(coordinates(f)[2], coordinates(f)[1])  # type: ignore[index]
                    for f in blocked
                ]
                needed = [v for v in needed if v]
                blocked_target = max(needed, key=_version_key) if needed else None

            groups.append(
                RemediationGroup(
                    file_path=file_path,
                    package=coordinates(found[0])[0],  # type: ignore[index]
                    target=target,
                    members=[f for f, _v in resolvable],
                    blocked=blocked,
                    blocked_target=blocked_target,
                )
            )
        return groups

    @staticmethod
    def _partition(
        findings: list[SecurityFinding], allow_major: bool
    ) -> tuple[list[tuple[SecurityFinding, str]], list[SecurityFinding]]:
        """Split findings into those one version can resolve and those that
        would need a major upgrade, with each resolvable one's smallest fix."""
        resolvable: list[tuple[SecurityFinding, str]] = []
        blocked: list[SecurityFinding] = []
        for finding in findings:
            coords = coordinates(finding)
            if coords is None:
                continue
            _package, installed, fixed = coords
            minimum = select_fixed_version(
                fixed, installed, same_major_only=not allow_major
            )
            if minimum is not None:
                resolvable.append((finding, minimum))
            else:
                blocked.append(finding)
        return resolvable, blocked

    # ------------------------------------------------------------------

    def generate(
        self,
        finding: SecurityFinding,
        siblings: list[SecurityFinding] | None = None,
        *,
        allow_major: bool = False,
    ) -> RemediationProposal | None:
        """Return a version-bump proposal, or None when not applicable.

        *siblings* are the other findings from the same scan. Any that concern
        the same package in the same manifest widen the target so one patch
        resolves all of them. Advisories that only a major upgrade resolves
        are left out unless *allow_major* is set.
        """
        return self._build(finding, siblings, allow_major, "advisory_database")

    def generate_major_for_review(
        self,
        finding: SecurityFinding,
        siblings: list[SecurityFinding] | None = None,
    ) -> RemediationProposal | None:
        """The patch that would resolve everything, major upgrade included.

        Tagged so it is never applied without a developer: the content is
        still determined by the advisory, but a major version can change an
        API and the target's tests are the only check on that.
        """
        return self._build(finding, siblings, True, "advisory_database_major")

    def _build(
        self,
        finding: SecurityFinding,
        siblings: list[SecurityFinding] | None,
        allow_major: bool,
        generated_by: str,
    ) -> RemediationProposal | None:
        if not self.can_remediate(finding):
            return None

        package, _installed, _fixed = coordinates(finding)  # type: ignore[misc]
        related = [finding]
        for other in siblings or []:
            if other is finding or other.file_path != finding.file_path:
                continue
            if not self.can_remediate(other):
                continue
            other_package = coordinates(other)[0]  # type: ignore[index]
            if _canonical(other_package) == _canonical(package):
                related.append(other)

        resolvable, blocked = self._partition(related, allow_major)
        if not resolvable:
            return None
        target = max((v for _f, v in resolvable), key=_version_key)

        path = (self._repo_root / finding.file_path).resolve()
        try:
            path.relative_to(self._repo_root)
            original = path.read_text(encoding="utf-8")
        except (ValueError, OSError):
            return None

        kind = self._manifest_kind(finding.file_path)
        if kind == "requirements":
            current = _current_requirement_pin(original, package)
            patched = self._bump_requirements(original, package, target)
        else:
            current = _current_package_json_pin(original, package)
            patched = self._bump_package_json(original, package, target)

        # The file is the source of truth for what is pinned now, not the
        # finding's record of what was installed when it was scanned. Never
        # move a pin backwards or sideways.
        if current is not None and _version_key(current) >= _version_key(target):
            return None
        if patched is None or patched == original:
            return None

        # Keep the diff exact. Stripping its trailing newline makes the last
        # "+" line apply without one, so a patch whose changed line is the
        # file's final line would silently remove the file's trailing newline.
        diff = "".join(
            difflib.unified_diff(
                original.splitlines(keepends=True),
                patched.splitlines(keepends=True),
                fromfile=f"a/{finding.file_path}",
                tofile=f"b/{finding.file_path}",
                n=3,
            )
        )
        if not diff.strip():
            return None

        ids = sorted({f.rule_id for f, _v in resolvable})
        shown = ", ".join(ids[:4]) + (f" and {len(ids) - 4} more" if len(ids) > 4 else "")
        rationale = (
            f"{package} {current or 'pinned'} is affected by {shown}. "
            f"{target} is the lowest version that resolves "
            f"{'all ' if len(ids) > 1 else ''}{len(ids)} "
            f"advisor{'ies' if len(ids) > 1 else 'y'}; this is a version "
            f"bump with no inferred content."
        )
        if blocked:
            left = sorted({f.rule_id for f in blocked})
            rationale += (
                f" {len(left)} further advisor{'ies are' if len(left) > 1 else 'y is'} "
                "fixed only on a later major version and left for review."
            )
        if current is not None and _major(target) != _major(current):
            rationale += (
                f" NOTE: this crosses a major version ({current} to {target}); "
                "check the project's changelog before relying on its tests alone."
            )
        return RemediationProposal(
            finding_id=finding.id,
            patch_diff=diff,
            rationale=rationale,
            generated_by=generated_by,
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
