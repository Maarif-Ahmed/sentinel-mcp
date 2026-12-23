"""
Behavioural tests for the bundled Python Semgrep rules.

These run the real Semgrep engine over small fixtures, because a taint rule
that validates is not the same as a taint rule that works. They pin both
directions: code that must be flagged, and the sanitised or parameterised
form of the same code that must not be.

Skipped where Semgrep is not installed.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from sentinel.scanners.semgrep import SemgrepAdapter

pytestmark = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep is not installed"
)

# file name -> source. One scan covers all of them.
FIXTURES: dict[str, str] = {
    "path_bad.py": (
        "from flask import request\n"
        "def view():\n"
        "    name = request.args.get('f')\n"
        "    return open('/srv/files/' + name).read()\n"
    ),
    "path_basename.py": (
        "import os\n"
        "from flask import request\n"
        "def view():\n"
        "    name = os.path.basename(request.args.get('f'))\n"
        "    return open('/srv/files/' + name).read()\n"
    ),
    "path_secure_filename.py": (
        "from flask import request\n"
        "from werkzeug.utils import secure_filename\n"
        "def view():\n"
        "    name = secure_filename(request.args.get('f'))\n"
        "    return open('/srv/files/' + name).read()\n"
    ),
    "path_exists.py": (
        "import os\n"
        "from flask import request\n"
        "def view():\n"
        "    p = request.args.get('f')\n"
        "    return str(os.path.exists('/srv/' + p))\n"
    ),
    "path_pathlib.py": (
        "import pathlib\n"
        "from flask import request\n"
        "def view():\n"
        "    base = pathlib.Path('/srv')\n"
        "    return str((base / request.args.get('f')).exists())\n"
    ),
    "division_not_a_path.py": (
        "from flask import request\n"
        "def view():\n"
        "    return str(10 / int(request.args.get('n')))\n"
    ),
    "xss_bad.py": (
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/x')\n"
        "def view():\n"
        "    name = request.args.get('n')\n"
        "    return f'<p>Hello {name}</p>'\n"
    ),
    "xss_json_dict.py": (
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "@app.route('/x')\n"
        "def view():\n"
        "    return {'echo': request.args.get('n')}\n"
    ),
    "xss_fastapi_string.py": (
        "from fastapi import APIRouter, Request\n"
        "router = APIRouter()\n"
        "@router.get('/x')\n"
        "async def view(request: Request):\n"
        "    return request.query_params.get('n')\n"
    ),
    "xss_escaped.py": (
        "from flask import Flask, request\n"
        "from markupsafe import escape\n"
        "app = Flask(__name__)\n"
        "@app.route('/x')\n"
        "def view():\n"
        "    name = escape(request.args.get('n'))\n"
        "    return f'<p>Hello {name}</p>'\n"
    ),
    "redirect_bad.py": (
        "from flask import request, redirect\n"
        "def view():\n"
        "    return redirect(request.args.get('next'))\n"
    ),
    "redirect_url_for.py": (
        "from flask import redirect, url_for\n"
        "def view():\n"
        "    return redirect(url_for('index'))\n"
    ),
    "sql_bad.py": (
        "from flask import request\n"
        "def view(cur):\n"
        "    term = request.args.get('q')\n"
        "    cur.execute(f\"SELECT * FROM t WHERE n = '{term}'\")\n"
    ),
    "sql_parameterised.py": (
        "from flask import request\n"
        "def view(cur):\n"
        "    term = request.args.get('q')\n"
        "    cur.execute('SELECT * FROM t WHERE n = ?', (term,))\n"
    ),
    "cmd_bad.py": (
        "import os\n"
        "from flask import request\n"
        "def view():\n"
        "    os.system('ping ' + request.args.get('h'))\n"
    ),
    "cmd_list_args.py": (
        "import subprocess\n"
        "from flask import request\n"
        "def view():\n"
        "    subprocess.run(['ping', '-c', '1', request.args.get('h')])\n"
    ),
    "xpath_bad.py": (
        "import lxml.etree\n"
        "from flask import request\n"
        "def view():\n"
        "    q = f\"/E[@id='{request.args.get('i')}']\"\n"
        "    return lxml.etree.XPath(q)\n"
    ),
    "ldap_bad.py": (
        "import ldap3\n"
        "from flask import request\n"
        "def view(conn):\n"
        "    conn.search('ou=u', f'(uid={request.args.get(\"u\")})')\n"
    ),
    "regex_search_not_ldap.py": (
        "import re\n"
        "from flask import request\n"
        "def view():\n"
        "    return str(re.search('a', request.args.get('x')))\n"
    ),
    "session_bad.py": (
        "from flask import request, session\n"
        "def view():\n"
        "    session['uid'] = request.args.get('u')\n"
    ),
    "deser_bad.py": (
        "import pickle\n"
        "from flask import request\n"
        "def view():\n"
        "    return pickle.loads(request.data)\n"
    ),
    "yaml_safe.py": (
        "import yaml\n"
        "from flask import request\n"
        "def view():\n"
        "    return yaml.load(request.data, Loader=yaml.SafeLoader)\n"
    ),
    "cookie_bad.py": (
        "def view(resp):\n"
        "    resp.set_cookie('sid', 'v', secure=False, httponly=True)\n"
    ),
    "cookie_good.py": (
        "def view(resp):\n"
        "    resp.set_cookie('sid', 'v', secure=True, httponly=True)\n"
    ),
    "random_bad.py": (
        "import random\n"
        "def token():\n"
        "    return str(random.normalvariate(0, 1))\n"
    ),
    "random_secrets.py": (
        "import secrets\n"
        "def token():\n"
        "    return secrets.token_hex(16)\n"
    ),
    "fastapi_sql_param.py": (
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.get('/search')\n"
        "async def search(q: str = ''):\n"
        "    cur = db.cursor()\n"
        "    cur.execute(\"SELECT * FROM t WHERE n = '\" + q + \"'\")\n"
    ),
    "fastapi_sql_parameterised.py": (
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.get('/search')\n"
        "async def search(q: str = ''):\n"
        "    cur = db.cursor()\n"
        "    cur.execute('SELECT * FROM t WHERE n = ?', (q,))\n"
    ),
    "flask_url_variable.py": (
        "import os\n"
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "@app.route('/run/<host>')\n"
        "def run(host):\n"
        "    os.system('ping ' + host)\n"
    ),
    "undecorated_param.py": (
        "import os\n"
        "def helper(host):\n"
        "    os.system('ping ' + host)\n"
    ),
    "send_file_not_xss.py": (
        "from flask import Flask, request, send_file\n"
        "app = Flask(__name__)\n"
        "@app.route('/dl')\n"
        "def dl():\n"
        "    return send_file(request.args.get('f'))\n"
    ),
    "clean.py": (
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "@app.route('/')\n"
        "def index():\n"
        "    return 'ok'\n"
    ),
}


@pytest.fixture(scope="module")
def scan() -> list:
    """One Semgrep run over every fixture.

    The files live in the repository rather than pytest's tmp_path. On the
    development machine a scan of a Temp directory took 80 seconds against
    under 10 inside the repository, which would have made this module cost
    more than the rest of the suite put together.

    They cannot go under tests/ itself: Semgrep's default ignore list skips
    any directory named tests, so nothing there would be scanned.
    """
    root = Path(__file__).resolve().parent.parent / "_semgrep_fixtures"
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir()
    try:
        for name, source in FIXTURES.items():
            (root / name).write_text(source, encoding="utf-8")
        yield SemgrepAdapter().run(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)


@pytest.fixture(scope="module")
def hits(scan) -> dict[str, set[str]]:
    by_file: dict[str, set[str]] = {name: set() for name in FIXTURES}
    for finding in scan:
        by_file[Path(finding.file_path).name].add(finding.rule_id.split(".")[-1])
    return by_file


@pytest.mark.parametrize(
    "fixture,rule",
    [
        ("path_bad.py", "path-traversal"),
        ("path_exists.py", "path-traversal"),
        ("path_pathlib.py", "path-traversal"),
        ("xss_bad.py", "cross-site-scripting"),
        ("redirect_bad.py", "open-redirect"),
        ("sql_bad.py", "sql-injection"),
        ("cmd_bad.py", "command-injection"),
        ("xpath_bad.py", "xpath-injection"),
        ("ldap_bad.py", "ldap-injection"),
        ("session_bad.py", "trust-boundary-violation"),
        ("deser_bad.py", "unsafe-deserialization"),
        ("cookie_bad.py", "cookie-without-secure-flag"),
        ("random_bad.py", "weak-random"),
        ("fastapi_sql_param.py", "sql-injection"),
        ("flask_url_variable.py", "command-injection"),
    ],
)
def test_vulnerable_code_is_flagged(hits, fixture, rule):
    assert rule in hits[fixture], f"{fixture} should trigger {rule}, got {hits[fixture]}"


@pytest.mark.parametrize(
    "fixture,rule",
    [
        ("path_basename.py", "path-traversal"),
        ("path_secure_filename.py", "path-traversal"),
        ("division_not_a_path.py", "path-traversal"),
        ("xss_escaped.py", "cross-site-scripting"),
        ("xss_json_dict.py", "cross-site-scripting"),
        ("xss_fastapi_string.py", "cross-site-scripting"),
        ("redirect_url_for.py", "open-redirect"),
        ("sql_parameterised.py", "sql-injection"),
        ("cmd_list_args.py", "command-injection"),
        ("regex_search_not_ldap.py", "ldap-injection"),
        ("yaml_safe.py", "unsafe-deserialization"),
        ("cookie_good.py", "cookie-without-secure-flag"),
        ("random_secrets.py", "weak-random"),
        ("fastapi_sql_parameterised.py", "sql-injection"),
        # A parameter is only a source on a routed handler, not on any function.
        ("undecorated_param.py", "command-injection"),
        ("send_file_not_xss.py", "cross-site-scripting"),
    ],
)
def test_safe_form_is_not_flagged(hits, fixture, rule):
    assert rule not in hits[fixture], f"{fixture} must not trigger {rule}"


def test_clean_code_produces_no_findings(hits):
    assert hits["clean.py"] == set()


def test_findings_carry_cwe_metadata(scan):
    sql = [f for f in scan if f.rule_id.endswith("sql-injection")]
    assert sql and sql[0].cwe_id == "CWE-89"


_FIXTURE_APPS = Path(__file__).resolve().parent.parent / "vulnerable-apps"


@pytest.mark.parametrize(
    "app,file,line",
    [
        ("flask-vulnerable", "app.py", 44),
        ("fastapi-vulnerable", "routers/public.py", 35),
    ],
)
def test_finds_the_real_path_traversals_bandit_cannot_see(app, file, line):
    """Each fixture app plants a path traversal that no Bandit rule covers.

    This is the recall the Python rules exist to add, on code that was not
    written to suit them. The line numbers belong to the fixtures, so editing
    those files means updating this test.
    """
    from sentinel.scanners.bandit import BanditAdapter

    root = _FIXTURE_APPS / app

    def hits(findings) -> set[tuple[str, int]]:
        return {
            (Path(f.file_path).resolve().relative_to(root.resolve()).as_posix(), f.line_start)
            for f in findings
            if str(f.cwe_id).endswith("22")
        }

    assert (file, line) in hits(SemgrepAdapter().run(root))
    if BanditAdapter().is_available():
        assert (file, line) not in hits(BanditAdapter().run(root)), (
            "Bandit now reports this too; the rule no longer adds recall here"
        )


def test_python_rules_are_part_of_the_default_rule_set():
    paths = {p.name for p in SemgrepAdapter()._rules_paths()}
    assert {"semgrep.yml", "semgrep-python.yml"} <= paths
