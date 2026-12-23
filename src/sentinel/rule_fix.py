"""
Deterministic code fixes: findings whose safe form is a fixed rewrite.

A dependency CVE names its own remedy. A handful of code findings do too,
because the unsafe construct has exactly one conventional safe spelling and
the change is a rewrite of the call, not a judgement about the program:

    yaml.load(x, Loader=...)        ->  yaml.safe_load(x)
    app.run(debug=True)             ->  app.run(debug=False)
    requests.get(u, verify=False)   ->  requests.get(u)
    resp.set_cookie(..., secure=False)  ->  secure=True   (or add the flag)
    random.choice(xs)               ->  secrets.SystemRandom().choice(xs)

SystemRandom exposes the same methods as random.Random, so the last rewrite
needs no change to how the value is used.

What this is not: it does not decide whether a fix is *wanted*. Turning off
the debugger changes a developer's local workflow; switching to safe_load
rejects a document that relied on constructing arbitrary objects. Those are
the reasons the patch still passes the same gates as everything else that is
applied unattended — preview in a temporary tree, the project's own tests,
rollback — and why the rewrites are few and fixed rather than open-ended.

Anything that needs the code understood (parameterising a query, replacing a
hash that protects stored data, quoting a shell argument) is a different kind
of change and stays a proposal.

The edits are made on the AST's own source positions rather than with
patterns over the text, so a string or comment that merely contains the same
words is never touched.
"""

from __future__ import annotations

import ast
import difflib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from sentinel.import_fix import complete_imports
from sentinel.schemas import RemediationProposal, SecurityFinding

# random.* functions that are drawn from a deterministic generator and so are
# unsuitable for tokens or keys. Mirrors the scanner rule.
_WEAK_RANDOM = {
    "random", "randint", "randrange", "choice", "choices", "sample", "shuffle",
    "uniform", "gauss", "normalvariate", "lognormvariate", "expovariate",
    "vonmisesvariate", "gammavariate", "betavariate", "paretovariate",
    "weibullvariate", "triangular", "getrandbits", "randbytes",
}

# One edit: replace source[start:end] with text.
Edit = tuple[int, int, str]


@dataclass(frozen=True)
class Transform:
    name: str
    why: str
    risk: str


class _Source:
    """Source text with AST (line, column) positions mapped to string offsets.

    ast column offsets count UTF-8 bytes, not characters, so a line holding a
    non-ASCII character before the call would otherwise be edited in the wrong
    place.
    """

    def __init__(self, text: str) -> None:
        self.text = text
        self._lines = text.splitlines(keepends=True)
        self._starts: list[int] = []
        total = 0
        for line in self._lines:
            self._starts.append(total)
            total += len(line)

    def offset(self, lineno: int, col: int) -> int:
        line = self._lines[lineno - 1]
        return self._starts[lineno - 1] + len(line.encode("utf-8")[:col].decode("utf-8", "ignore"))

    def span(self, node: ast.AST) -> tuple[int, int]:
        return (
            self.offset(node.lineno, node.col_offset),
            self.offset(node.end_lineno, node.end_col_offset),
        )

    def segment(self, node: ast.AST) -> str:
        start, end = self.span(node)
        return self.text[start:end]


def _apply(text: str, edits: list[Edit]) -> str:
    for start, end, replacement in sorted(edits, reverse=True):
        text = text[:start] + replacement + text[end:]
    return text


def _attr_chain(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _attr_chain(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""


def _keyword(call: ast.Call, name: str) -> ast.keyword | None:
    return next((k for k in call.keywords if k.arg == name), None)


def _is_const(node: ast.AST, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


# ---------------------------------------------------------------------------
# The rewrites. Each takes the source and the call and returns edits, or None
# when the call is not in the shape the rewrite is written for.
# ---------------------------------------------------------------------------


def _yaml_safe_load(src: _Source, call: ast.Call) -> list[Edit] | None:
    if _attr_chain(call.func) != "yaml.load":
        return None
    if not call.args or isinstance(call.args[0], ast.Starred):
        return None
    start, end = src.span(call)
    return [(start, end, f"yaml.safe_load({src.segment(call.args[0])})")]


def _debug_off(src: _Source, call: ast.Call) -> list[Edit] | None:
    if not isinstance(call.func, ast.Attribute) or call.func.attr != "run":
        return None
    debug = _keyword(call, "debug")
    if debug is None or not _is_const(debug.value, True):
        return None
    start, end = src.span(debug.value)
    return [(start, end, "False")]


def _drop_verify_false(src: _Source, call: ast.Call) -> list[Edit] | None:
    verify = _keyword(call, "verify")
    if verify is None or not _is_const(verify.value, False):
        return None
    start, end = src.span(verify)
    text = src.text

    # Take the comma that follows it, and the blanks after that; if it is the
    # last argument there is none, so take the one before it instead.
    after = end
    while after < len(text) and text[after] in " \t":
        after += 1
    if after < len(text) and text[after] == ",":
        after += 1
        while after < len(text) and text[after] in " \t":
            after += 1
        return [(start, after, "")]

    before = start
    while before > 0 and text[before - 1] in " \t\r\n":
        before -= 1
    if before > 0 and text[before - 1] == ",":
        return [(before - 1, end, "")]
    return [(start, end, "")]  # the only argument


def _cookie_flag(flag: str) -> Callable[[_Source, ast.Call], list[Edit] | None]:
    def rewrite(src: _Source, call: ast.Call) -> list[Edit] | None:
        if not isinstance(call.func, ast.Attribute) or call.func.attr != "set_cookie":
            return None
        existing = _keyword(call, flag)
        if existing is not None:
            if not _is_const(existing.value, False):
                return None  # set from a variable; not ours to decide
            start, end = src.span(existing.value)
            return [(start, end, "True")]
        # Absent: add it after the last argument, which stays valid whether the
        # call is on one line or wrapped.
        last = max(
            [*call.args, *(k for k in call.keywords)],
            key=lambda n: (n.end_lineno, n.end_col_offset),
            default=None,
        )
        if last is None:
            return None
        _, end = src.span(last)
        return [(end, end, f", {flag}=True")]

    return rewrite


def _system_random(src: _Source, call: ast.Call) -> list[Edit] | None:
    func = call.func
    if not (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id == "random"
        and func.attr in _WEAK_RANDOM
    ):
        return None
    start, end = src.span(func.value)
    return [(start, end, "secrets.SystemRandom()")]


_TRANSFORMS: dict[str, tuple[Transform, Callable]] = {
    "yaml": (
        Transform(
            "yaml.safe_load",
            "yaml.load without a safe loader can construct arbitrary Python "
            "objects from the document; safe_load builds plain data only.",
            "A document that relied on object construction will be rejected.",
        ),
        _yaml_safe_load,
    ),
    "debug": (
        Transform(
            "debug=False",
            "Flask's debug mode serves an interactive console that executes "
            "code for anyone who can reach it.",
            "Local runs lose the debugger and auto-reload.",
        ),
        _debug_off,
    ),
    "verify": (
        Transform(
            "restore certificate verification",
            "verify=False disables TLS certificate checks; removing the "
            "argument restores the library default.",
            "A server with a self-signed certificate will now be refused.",
        ),
        _drop_verify_false,
    ),
    "secure": (
        Transform(
            "secure=True",
            "A cookie without the Secure flag is also sent over plain HTTP.",
            "The cookie is no longer sent on http:// requests, including local ones.",
        ),
        _cookie_flag("secure"),
    ),
    "httponly": (
        Transform(
            "httponly=True",
            "A cookie without HttpOnly can be read by page scripts.",
            "Client-side code that read the cookie will stop seeing it.",
        ),
        _cookie_flag("httponly"),
    ),
    "random": (
        Transform(
            "secrets.SystemRandom",
            "random is a deterministic generator whose output can be "
            "predicted; SystemRandom draws from the operating system and has "
            "the same methods.",
            "Slower, and no longer reproducible from a seed.",
        ),
        _system_random,
    ),
}


_SQLCMD_META = {
    "sql": Transform(
        "parameterised query",
        "String-built SQL lets input change the statement; a placeholder with the "
        "value passed to execute() keeps the value out of the SQL text.",
        "The placeholder style comes from the DB driver; a value that was quoted as a "
        "number or text is now bound by the driver, which can change type coercion.",
    ),
    "cmd": Transform(
        "argument list instead of a shell string",
        "A shell string lets input add commands; an argument list runs one program "
        "and passes each value as a single argument.",
        "A value that begins with '-' can still be read as an option by the program, "
        "and shell features (pipes, globs, variables) are no longer available.",
    ),
}


def _kind_for(finding: SecurityFinding) -> str | None:
    rule = finding.rule_id
    short = rule.rsplit(".", 1)[-1]
    if rule == "B608" or short == "sql-injection":
        return "sql"
    if rule in {"B602", "B605", "B604"} or short == "command-injection":
        return "cmd"
    if rule == "B506" or short == "unsafe-deserialization":
        return "yaml"
    if rule == "B201":
        return "debug"
    if rule == "B501":
        return "verify"
    if short == "cookie-without-secure-flag":
        return "secure"
    if short == "cookie-without-httponly-flag":
        return "httponly"
    if rule == "B311" or short == "weak-random":
        return "random"
    return None


def _candidate_calls(tree: ast.AST, line: int) -> list[ast.Call]:
    """Calls that start on *line*, then calls that merely span it."""
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    starting = [c for c in calls if c.lineno == line]
    spanning = [c for c in calls if c.lineno < line <= (c.end_lineno or c.lineno)]
    key = lambda c: (c.end_lineno - c.lineno, c.col_offset)  # noqa: E731
    return sorted(starting, key=key) + sorted(spanning, key=key)


def transform_source(
    source: str, finding: SecurityFinding, repo_root: Path | None = None
) -> tuple[str, Transform] | None:
    """Apply the rewrite for *finding* to *source*, or None if none applies.

    Imports are not touched here, so several findings in one file can be fixed
    from the bottom up without their line numbers shifting.
    """
    kind = _kind_for(finding)
    if kind is None:
        return None
    if kind in _SQLCMD_META:
        from sentinel.sqlcmd_fix import transform

        done = transform(source, kind, finding.line_start, repo_root)
        return (done.source, _SQLCMD_META[kind]) if done else None
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    meta, rewrite = _TRANSFORMS[kind]
    src = _Source(source)
    for call in _candidate_calls(tree, finding.line_start):
        edits = rewrite(src, call)
        if edits:
            patched = _apply(source, edits)
            if patched != source:
                return patched, meta
    return None


# ---------------------------------------------------------------------------
# Proposal
# ---------------------------------------------------------------------------


class RuleTransformRemediator:
    """Builds a proposal from a fixed rewrite, with no model involved."""

    def __init__(self, repo_root: Path) -> None:
        self._repo_root = Path(repo_root).resolve()

    def can_remediate(self, finding: SecurityFinding) -> bool:
        return (
            finding.file_path.endswith(".py")
            and finding.scanner in {"bandit", "semgrep"}
            and _kind_for(finding) is not None
        )

    def generate(self, finding: SecurityFinding) -> RemediationProposal | None:
        if not self.can_remediate(finding):
            return None

        path = (self._repo_root / finding.file_path).resolve()
        try:
            path.relative_to(self._repo_root)
            original = path.read_text(encoding="utf-8")
        except (ValueError, OSError):
            return None

        result = transform_source(original, finding, self._repo_root)
        if result is None:
            return None
        patched, meta = result

        added: list[str] = []
        patched, added = complete_imports(patched)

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

        note = f" Adds `import {', '.join(added)}`." if added else ""
        return RemediationProposal(
            finding_id=finding.id,
            patch_diff=diff,
            rationale=(
                f"{meta.name}: {meta.why} This is a fixed rewrite with no inferred "
                f"content.{note} Behaviour change to be aware of: {meta.risk}"
            ),
            generated_by="rule_transform",
            confidence_score=1.0,
        )
