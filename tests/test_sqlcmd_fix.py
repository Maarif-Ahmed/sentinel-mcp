"""SQL and shell-command rewrites: what they change, and what they refuse."""

from __future__ import annotations

import ast

import pytest

from sentinel.sqlcmd_fix import transform


def _fix(kind: str, source: str, line: int = 3) -> str | None:
    result = transform(source, kind, line)
    return None if result is None else result.source


def test_percent_format_becomes_a_bound_parameter() -> None:
    out = _fix(
        "sql",
        "import sqlite3\ndef f(c, n):\n    c.execute(\"SELECT * FROM t WHERE n = '%s'\" % n)\n",
    )
    assert out is not None
    assert "execute('SELECT * FROM t WHERE n = ?', (n,))" in out


def test_fstring_like_clause_wraps_the_value_in_the_wildcards() -> None:
    out = _fix(
        "sql",
        "import sqlite3\ndef f(c, n):\n    q = f\"SELECT * FROM t WHERE n LIKE '%{n}%'\"\n    c.execute(q)\n",
    )
    assert out is not None
    assert "'SELECT * FROM t WHERE n LIKE ?'" in out
    assert "c.execute(q, ('%' + str(n) + '%',))" in out


def test_placeholder_follows_the_driver() -> None:
    sqlite = _fix("sql", "import sqlite3\ndef f(c, n):\n    c.execute('SELECT 1 WHERE id = ' + n)\n")
    pg = _fix("sql", "import psycopg2\ndef f(c, n):\n    c.execute('SELECT 1 WHERE id = ' + n)\n")
    assert sqlite is not None and "id = ?'" in sqlite
    assert pg is not None and "id = %s'" in pg


def test_unknown_driver_is_refused() -> None:
    assert _fix("sql", "def f(c, n):\n    c.execute('SELECT 1 WHERE id = ' + n)\n") is None


def test_a_value_in_a_table_name_cannot_be_a_parameter() -> None:
    src = "import sqlite3\ndef f(c, t):\n    c.execute(f\"SELECT * FROM {t}\")\n"
    assert _fix("sql", src) is None


def test_a_query_variable_used_twice_is_refused() -> None:
    src = (
        "import sqlite3\ndef f(c, n):\n    q = 'SELECT 1 WHERE id = ' + n\n"
        "    c.execute(q)\n    log(q)\n"
    )
    assert _fix("sql", src, line=3) is None


def test_two_values_become_two_parameters_in_order() -> None:
    out = _fix(
        "sql",
        "import sqlite3\ndef f(c, a, b):\n    c.execute(\"SELECT 1 WHERE a=%s AND b='%s'\" % (a, b))\n",
    )
    assert out is not None and "(a, b)" in out and "a=?" in out and "b=?" in out


def test_already_parameterised_call_is_left_alone() -> None:
    src = "import sqlite3\ndef f(c, n):\n    c.execute('SELECT 1 WHERE id = ?', (n,))\n"
    assert _fix("sql", src) is None


def test_shell_string_becomes_an_argument_list() -> None:
    out = _fix("cmd", "import subprocess\ndef f(d):\n    subprocess.call('ls %s' % d, shell=True)\n")
    assert out is not None
    assert "subprocess.call(['ls', d])" in out
    assert "shell" not in out


def test_os_system_becomes_subprocess_call() -> None:
    out = _fix("cmd", "import os\ndef f(a):\n    os.system('convert ' + a + ' out.png')\n")
    assert out is not None
    assert "subprocess.call(['convert', a, 'out.png'])" in out


def test_indirect_command_variable_is_rewritten_in_place() -> None:
    out = _fix(
        "cmd",
        "import subprocess\ndef f(a):\n    cmd = f'ping -c 1 {a}'\n    subprocess.check_output(cmd, shell=True)\n",
    )
    assert out is not None
    assert "cmd = ['ping', '-c', '1', a]" in out
    assert "check_output(cmd)" in out


@pytest.mark.parametrize(
    "command",
    ["'cat ' + a + ' | wc'", "'echo ' + a + ' > out.txt'", "'ls ' + a + ' && rm x'", "'echo $HOME ' + a"],
)
def test_shell_features_are_refused(command: str) -> None:
    src = f"import os\ndef f(a):\n    os.system({command})\n"
    assert _fix("cmd", src) is None


def test_a_whole_command_from_a_variable_is_refused() -> None:
    assert _fix("cmd", "import os\ndef f(c):\n    os.system(c)\n") is None


@pytest.mark.parametrize("kind,src", [
    ("sql", "import sqlite3\ndef f(c, n):\n    c.execute('SELECT 1 WHERE id = ' + n)\n"),
    ("cmd", "import subprocess\ndef f(d):\n    subprocess.run('ls ' + d, shell=True)\n"),
])
def test_output_always_parses(kind: str, src: str) -> None:
    out = _fix(kind, src)
    assert out is not None
    ast.parse(out)


def test_sqlalchemy_text_uses_named_bind_parameters() -> None:
    out = _fix(
        "sql",
        "from sqlalchemy import text\ndef f(db, u):\n    q = f\"SELECT * FROM users WHERE username = '{u}'\"\n    r = db.session.execute(text(q))\n",
    )
    assert out is not None
    assert "q = 'SELECT * FROM users WHERE username = :p0'" in out
    assert 'execute(text(q), {"p0": u})' in out


def test_django_cursor_uses_percent_s_placeholders() -> None:
    out = _fix(
        "sql",
        "from django.db import connection\ndef f(ip):\n    with connection.cursor() as c:\n        c.execute(\"SELECT * FROM t WHERE ip='%s'\" % ip)\n",
        line=4,
    )
    assert out is not None and "execute('SELECT * FROM t WHERE ip=%s', (ip,))" in out


def test_rescan_confirms_one_of_two_same_kind_findings_fixed(tmp_path) -> None:
    """Fixing one os.system call must verify even though another remains."""
    from sentinel.orchestrator import ScanOrchestrator
    from sentinel.rule_fix import RuleTransformRemediator
    from sentinel.scanners.bandit import BanditAdapter
    from sentinel.verification import ProposalValidator

    if not BanditAdapter().is_available():
        pytest.skip("bandit is not installed")
    (tmp_path / "a.py").write_text(
        "import os\n\ndef one(a):\n    os.system('ls ' + a)\n\ndef two(b):\n    os.system('ps ' + b)\n",
        encoding="utf-8",
    )
    found = [e.finding for e in ScanOrchestrator(scanners=[BanditAdapter()]).scan(tmp_path)]
    target = next(f for f in found if f.rule_id == "B605" and f.line_start == 4)
    proposal = RuleTransformRemediator(tmp_path).generate(target)
    assert proposal is not None
    result = ProposalValidator(tmp_path).validate(proposal.patch_diff, target)
    assert result["finding_undetected"] is True
