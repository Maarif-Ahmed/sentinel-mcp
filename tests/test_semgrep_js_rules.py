"""Behavioural tests for the JavaScript Semgrep rules: flagged, and not flagged."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from sentinel.scanners.semgrep import SemgrepAdapter

pytestmark = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep is not installed"
)

FIXTURES: dict[str, str] = {
    "err_bad.js": "app.get('/a', (req, res) => { db.q(1, (err, r) => { if (err) { res.status(500).send(err); } }); });\n",
    "err_json_bad.js": "function h(req, res) { try { x(); } catch (error) { res.status(500).json({ error: error }); } }\n",
    "err_ok.js": "function h(req, res) { try { x(); } catch (error) { log(error); res.status(500).send('Something went wrong'); } }\n",
    "secret_bad.js": "app.use(session({ secret: 'keyboard cat', resave: false }));\n",
    "secret_env.js": "app.use(session({ secret: process.env.SESSION_SECRET, resave: false }));\n",
    "jwt_bad.js": "const t = jwt.sign({ id: 1 }, 'hunter2-signing-key');\n",
    "jwt_ok.js": "const t = jwt.sign({ id: 1 }, process.env.JWT_KEY);\n",
    "cred_bad.js": "module.exports = { db: { password: 'sup3rs3cret' } };\n",
    "cred_env.js": "module.exports = { db: { password: process.env.DB_PASSWORD } };\n",
    "conn_bad.js": "const url = 'postgres://admin:s3cret@db.internal/app';\n",
    "conn_ok.js": "const url = 'postgres://db.internal/app';\n",
    "cookie_false.js": "app.use(session({ secret: s, cookie: { secure: false } }));\n",
    "cookie_none.js": "app.use(session({ secret: s, resave: true }));\n",
    "cookie_ok.js": "app.use(session({ secret: s, cookie: { secure: true, httpOnly: true } }));\n",
    "nosql_bad.js": "app.post('/login', (req, res) => { User.findOne({ username: req.body.username, password: req.body.password }); });\n",
    "nosql_ok.js": "app.post('/login', (req, res) => { User.findOne({ username: String(req.body.username) }); });\n",
    "where_bad.js": "Model.find({ $where: 'this.a == ' + x });\n",
    "hash_bad.js": "const h = crypto.createHash('sha256').update(password).digest('hex');\n",
    "hash_ok.js": "const h = crypto.createHash('sha256').update(fileBytes).digest('hex');\n",
    "deser_bad.js": "const obj = serialize.unserialize(req.cookies.profile);\n",
    "sql_bad.js": "function find(name) { const q = \"SELECT * FROM products WHERE name = '\" + name + \"'\"; return db.one(q); }\n",
    "sql_tpl_bad.js": "function find(id) { return db.query(`SELECT * FROM t WHERE id = ${id}`); }\n",
    "sql_ok.js": "function find(id) { return db.query('SELECT * FROM t WHERE id = $1', [id]); }\n",
}


@pytest.fixture(scope="module")
def hits() -> dict[str, set[str]]:
    root = Path(__file__).resolve().parent.parent / "_semgrep_js_fixtures"
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir()
    try:
        for name, body in FIXTURES.items():
            (root / name).write_text(body, encoding="utf-8")
        found = SemgrepAdapter().run(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    by_file: dict[str, set[str]] = {name: set() for name in FIXTURES}
    for f in found:
        by_file[Path(f.file_path).name].add(f.rule_id.split(".")[-1])
    return by_file


@pytest.mark.parametrize("fixture,rule", [
    ("err_bad.js", "error-disclosure"),
    ("err_json_bad.js", "error-disclosure"),
    ("secret_bad.js", "hardcoded-secret-key"),
    ("jwt_bad.js", "jwt-hardcoded-secret"),
    ("cred_bad.js", "hardcoded-credential"),
    ("conn_bad.js", "credentials-in-connection-string"),
    ("cookie_false.js", "cookie-secure-false"),
    ("cookie_none.js", "session-cookie-without-secure"),
    ("nosql_bad.js", "nosql-injection"),
    ("where_bad.js", "mongo-where-operator"),
    ("hash_bad.js", "weak-password-hashing"),
    ("deser_bad.js", "unsafe-deserialization"),
    ("sql_bad.js", "sql-string-building"),
    ("sql_tpl_bad.js", "sql-string-building"),
])
def test_vulnerable_form_is_flagged(hits, fixture, rule):
    assert rule in hits[fixture], f"{fixture}: expected {rule}, got {hits[fixture]}"


@pytest.mark.parametrize("fixture,rule", [
    ("err_ok.js", "error-disclosure"),
    ("secret_env.js", "hardcoded-secret-key"),
    ("jwt_ok.js", "jwt-hardcoded-secret"),
    ("cred_env.js", "hardcoded-credential"),
    ("conn_ok.js", "credentials-in-connection-string"),
    ("cookie_ok.js", "cookie-secure-false"),
    ("cookie_ok.js", "session-cookie-without-secure"),
    ("nosql_ok.js", "nosql-injection"),
    ("hash_ok.js", "weak-password-hashing"),
    ("sql_ok.js", "sql-string-building"),
])
def test_safe_form_is_not_flagged(hits, fixture, rule):
    assert rule not in hits[fixture], f"{fixture} must not trigger {rule}"


def test_one_unparsable_file_does_not_discard_the_other_findings():
    root = Path(__file__).resolve().parent.parent / "_semgrep_partial_fixtures"
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir()
    try:
        (root / "good.js").write_text(FIXTURES["secret_bad.js"], encoding="utf-8")
        (root / "broken.js").write_text("function ( { 01* \n", encoding="utf-8")
        adapter = SemgrepAdapter()
        found = adapter.run(root)
        strict = None
        try:
            adapter.run_paths(root, [root / "broken.js"])
        except Exception as exc:  # a single-file rescan must stay strict
            strict = exc
    finally:
        shutil.rmtree(root, ignore_errors=True)
    assert any("hardcoded-secret-key" in f.rule_id for f in found)
    assert adapter.warnings and "partial" in adapter.warnings[0]
    assert strict is not None, "a rescan of an unreadable file must not read as clean"
