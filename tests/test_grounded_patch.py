"""
Tests for the grounded patch path (Phase 2a).

The model returns one replacement line; the OLD line comes from the file and
difflib builds the hunk. The model never writes diff structure, so it cannot
invent surrounding code — but only if the reply actually parses. Diagnostics
on a 3B model showed it returning fenced blocks, 'NEW:' prefixes and echoed
line numbering, each of which silently dropped the answer and fell through to
the ungrounded fallback.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.llm.base import LLMProvider
from sentinel.remediation import PatchGenerator
from sentinel.schemas import SecurityFinding

_SOURCE = (
    "def search(request):\n"
    '    term = request.GET.get("q", "")\n'
    "    cursor = connection.cursor()\n"
    '    query = "SELECT id FROM products WHERE name LIKE \'%" + term + "%\'"\n'
    "    cursor.execute(query)\n"
)


class _ScriptedLLM(LLMProvider):
    """Returns canned replies in order."""

    def __init__(self, *replies: str) -> None:
        self._replies = list(replies)
        self.calls: list[str] = []

    @property
    def model_id(self) -> str:
        return "scripted"

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        self.calls.append(user_prompt)
        return self._replies.pop(0) if self._replies else ""


def _repo(tmp_path: Path) -> Path:
    (tmp_path / "views.py").write_text(_SOURCE, encoding="utf-8")
    return tmp_path


def _finding() -> SecurityFinding:
    return SecurityFinding(
        canonical_id="c1", scanner="bandit", rule_id="B608",
        file_path="views.py", line_start=4, line_end=4,
        severity="medium", confidence="medium", cwe_id="CWE-89",
        message="SQL built by string concatenation",
    )


class TestReplacementParsing:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ('NEW: query = "SELECT %s"', 'query = "SELECT %s"'),
            ("```python\nos.system(safe)\n```", "os.system(safe)"),
            ('   4     query = "SELECT %s"', 'query = "SELECT %s"'),
            ('  12 >>> token = os.environ["T"]', 'token = os.environ["T"]'),
            ("SECRET = os.environ['S']", "SECRET = os.environ['S']"),
            ("Line 1: x = safe()", "x = safe()"),
        ],
    )
    def test_recovers_the_code_line(self, raw, expected):
        assert PatchGenerator._parse_replacement(raw).strip() == expected

    def test_cannot_patch_yields_nothing(self):
        assert PatchGenerator._parse_replacement("CANNOT_PATCH") == ""

    def test_empty_yields_nothing(self):
        assert PatchGenerator._parse_replacement("") == ""

    def test_skips_comment_only_replies(self):
        assert PatchGenerator._parse_replacement("# I cannot do this") == ""


class TestGroundedPath:
    def test_old_line_comes_from_the_file_not_the_model(self, tmp_path):
        gen = PatchGenerator(_ScriptedLLM(), _repo(tmp_path))
        assert "term" in gen._actual_line(_finding())

    def test_grounded_diff_is_built_when_reply_parses(self, tmp_path):
        llm = _ScriptedLLM(
            "the query concatenates input\nuse a parameter",       # phase 1
            'NEW: query = "SELECT id FROM products WHERE name LIKE %s"',  # phase 2a
        )
        proposal = PatchGenerator(llm, _repo(tmp_path)).generate(_finding(), None)

        assert "+difflib" in proposal.generated_by, "should use the grounded path"
        assert "--- a/views.py" in proposal.patch_diff
        assert "LIKE %s" in proposal.patch_diff

    def test_grounded_diff_touches_only_the_flagged_line(self, tmp_path):
        llm = _ScriptedLLM(
            "desc",
            'query = "SELECT id FROM products WHERE name LIKE %s"',
        )
        proposal = PatchGenerator(llm, _repo(tmp_path)).generate(_finding(), None)

        changed = [
            line for line in proposal.patch_diff.splitlines()
            if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
        ]
        assert len(changed) == 2  # exactly one removal and one addition

    def test_identical_replacement_is_not_a_patch(self, tmp_path):
        # Echoing the line back must not produce an empty diff that still
        # reads as a successful grounded patch.
        llm = _ScriptedLLM(
            "desc",
            'query = "SELECT id FROM products WHERE name LIKE \'%" + term + "%\'"',
        )
        proposal = PatchGenerator(llm, _repo(tmp_path)).generate(_finding(), None)
        assert "+difflib" not in proposal.generated_by

    def test_multiline_finding_skips_the_grounded_path(self, tmp_path):
        f = _finding()
        f = f.model_copy(update={"line_end": 5})
        llm = _ScriptedLLM("desc", "x = 1")
        proposal = PatchGenerator(llm, _repo(tmp_path)).generate(f, None)
        assert "+difflib" not in proposal.generated_by
