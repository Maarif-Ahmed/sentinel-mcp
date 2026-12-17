"""
Tests for deterministic import insertion.

The grounded patch path constrains the model to one line, which means it
cannot add the import that line needs. This closes that gap mechanically —
and must refuse anything it cannot resolve from the standard library, since
inventing an import is the failure the grounded path exists to prevent.
"""

from __future__ import annotations

import ast

import pytest

from sentinel.import_fix import (
    ALLOWED_IMPORTS,
    complete_imports,
    imported_names,
    insert_imports,
    missing_imports,
)


class TestDetection:
    def test_finds_a_module_used_but_not_imported(self):
        src = "def ping(host):\n    os.system(shlex.quote(host))\n"
        assert "shlex" in missing_imports(src)

    def test_ignores_modules_already_imported(self):
        src = "import shlex\n\ndef ping(h):\n    return shlex.quote(h)\n"
        assert missing_imports(src) == []

    def test_respects_import_aliases(self):
        src = "import os.path as osp\nimport os\n\nx = os.getenv('A')\n"
        assert missing_imports(src) == []

    def test_from_import_counts(self):
        src = "from os import getenv\nimport os\nx = os.sep\n"
        assert missing_imports(src) == []

    def test_only_allowlisted_modules(self):
        # requests is not stdlib; adding it is a dependency decision.
        src = "def f():\n    return requests.get('http://x')\n"
        assert "requests" not in missing_imports(src)

    def test_bare_name_is_not_a_module_reference(self):
        src = "json = 5\nx = json\n"
        assert missing_imports(src) == []

    def test_syntax_error_yields_nothing(self):
        assert missing_imports("def (((") == []


class TestInsertionPlacement:
    def test_inserts_after_the_docstring(self):
        src = '"""Module docstring."""\n\ndef f():\n    return shlex.quote("x")\n'
        out, added = complete_imports(src)
        assert added == ["shlex"]
        lines = out.splitlines()
        assert lines[0] == '"""Module docstring."""'
        assert "import shlex" in lines[1] or "import shlex" in lines[2]

    def test_appends_to_an_existing_import_block(self):
        src = "import os\nimport sys\n\nx = shlex.quote('a')\n"
        out, _ = complete_imports(src)
        lines = [l for l in out.splitlines() if l.strip()]
        assert lines[:3] == ["import os", "import sys", "import shlex"]

    def test_inserts_at_the_top_when_there_are_no_imports(self):
        src = "x = json.loads('{}')\n"
        out, _ = complete_imports(src)
        assert out.splitlines()[0] == "import json"

    def test_result_still_parses(self):
        src = '"""Doc."""\nimport os\n\n\ndef f():\n    return shlex.quote(os.sep)\n'
        out, _ = complete_imports(src)
        ast.parse(out)  # must not raise

    def test_no_change_when_nothing_is_missing(self):
        src = "import json\nx = json.loads('{}')\n"
        out, added = complete_imports(src)
        assert added == []
        assert out == src

    def test_several_modules_are_sorted(self):
        src = "x = shlex.quote(json.dumps(os.environ))\n"
        _out, added = complete_imports(src)
        assert added == ["json", "os", "shlex"]


class TestAllowlist:
    def test_covers_what_security_fixes_reach_for(self):
        for module in ("shlex", "json", "os", "secrets", "hashlib", "subprocess"):
            assert module in ALLOWED_IMPORTS

    def test_excludes_third_party(self):
        for module in ("requests", "yaml", "django", "flask", "numpy"):
            assert module not in ALLOWED_IMPORTS


class TestImportedNames:
    def test_collects_plain_aliased_and_from_imports(self):
        tree = ast.parse("import os\nimport numpy as np\nfrom pathlib import Path\n")
        names = imported_names(tree)
        assert {"os", "np", "Path", "pathlib"} <= names


class TestGroundedPatchCompletesImports:
    """End to end: a replacement line that needs an import gets one."""

    def test_patch_includes_the_missing_import(self, tmp_path):
        from sentinel.llm.base import LLMProvider
        from sentinel.remediation import PatchGenerator
        from sentinel.schemas import SecurityFinding

        source = (
            '"""Network helpers."""\n'
            "import os\n"
            "\n"
            "def ping(host):\n"
            '    os.system("ping -c 1 " + host)\n'
        )
        (tmp_path / "net.py").write_text(source, encoding="utf-8")

        class _LLM(LLMProvider):
            def __init__(self):
                self._replies = [
                    "unsanitised input reaches the shell\nquote the argument",
                    'os.system("ping -c 1 " + shlex.quote(host))',
                ]

            @property
            def model_id(self):
                return "scripted"

            def complete(self, system_prompt, user_prompt):
                return self._replies.pop(0) if self._replies else ""

        finding = SecurityFinding(
            canonical_id="c", scanner="bandit", rule_id="B605",
            file_path="net.py", line_start=5, line_end=5,
            severity="high", confidence="high", cwe_id="CWE-78",
            message="shell command built from input",
        )

        proposal = PatchGenerator(_LLM(), tmp_path).generate(finding, None)

        assert "+difflib" in proposal.generated_by
        assert "+import shlex" in proposal.patch_diff
        assert "shlex.quote(host)" in proposal.patch_diff
