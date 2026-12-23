"""Project-level CSRF and missing-authentication checks."""

from pathlib import Path

import pytest

from sentinel.scanners.webcheck import WebCheckAdapter


def _scan(tmp_path: Path, files: dict[str, str]):
    for name, body in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    return WebCheckAdapter().run(tmp_path)


def _rules(findings):
    return sorted(f.rule_id.rsplit(".", 1)[-1] for f in findings)


FLASK = """
from flask import Flask, session
app = Flask(__name__)
app.secret_key = 'x'

@app.route('/transfer', methods=['POST'])
def transfer():
    return 'ok'
"""


def test_flask_post_without_protection_is_csrf_and_unauthenticated(tmp_path):
    found = _scan(tmp_path, {"app.py": FLASK})
    assert _rules(found) == ["missing-authentication", "missing-csrf-protection"]
    assert {f.cwe_id for f in found} == {"CWE-352", "CWE-306"}
    assert all(f.confidence == "low" for f in found)


def test_csrf_protection_anywhere_in_the_project_silences_csrf(tmp_path):
    found = _scan(tmp_path, {
        "app.py": FLASK,
        "ext.py": "from flask_wtf.csrf import CSRFProtect\ncsrf = CSRFProtect()\n",
    })
    assert "missing-csrf-protection" not in _rules(found)


def test_no_cookies_means_no_csrf_finding(tmp_path):
    api = FLASK.replace("from flask import Flask, session", "from flask import Flask").replace(
        "app.secret_key = 'x'\n", "")
    assert "missing-csrf-protection" not in _rules(_scan(tmp_path, {"app.py": api}))


def test_auth_decorator_or_session_lookup_counts_as_authenticated(tmp_path):
    guarded = FLASK.replace("def transfer", "@login_required\ndef transfer")
    assert "missing-authentication" not in _rules(_scan(tmp_path, {"app.py": guarded}))
    looked_up = FLASK.replace("    return 'ok'", "    user = session['user']\n    return 'ok'")
    assert "missing-authentication" not in _rules(_scan(tmp_path / "b", {"app.py": looked_up}))


def test_token_guarded_route_is_not_csrf(tmp_path):
    guarded = FLASK.replace("def transfer", "@token_required\ndef transfer")
    assert "missing-csrf-protection" not in _rules(_scan(tmp_path, {"app.py": guarded}))


@pytest.mark.parametrize("path", ["/login", "/register", "/health", "/"])
def test_public_by_design_paths_are_not_reported_as_unauthenticated(tmp_path, path):
    src = FLASK.replace("/transfer", path)
    assert "missing-authentication" not in _rules(_scan(tmp_path, {"app.py": src}))


def test_read_only_route_on_plain_path_is_not_reported(tmp_path):
    src = "from flask import Flask\napp = Flask(__name__)\n@app.route('/hello')\ndef hello():\n    return 'hi'\n"
    assert _scan(tmp_path, {"app.py": src}) == []


def test_fastapi_auth_dependency_is_recognised(tmp_path):
    src = (
        "from fastapi import FastAPI, Depends\napp = FastAPI()\n"
        "@app.delete('/items/{i}')\n"
        "def rm(i: int, user=Depends(get_current_user)):\n    return {}\n"
    )
    assert "missing-authentication" not in _rules(_scan(tmp_path, {"main.py": src}))
    bare = src.replace(", user=Depends(get_current_user)", "")
    assert "missing-authentication" in _rules(_scan(tmp_path / "b", {"main.py": bare}))


EXPRESS = """
const express = require('express');
const router = express.Router();
router.post('/delete', (req, res) => { res.send('gone'); });
"""


def test_express_unguarded_state_change_is_reported(tmp_path):
    found = _scan(tmp_path, {"routes.js": EXPRESS, "app.js": "app.use(require('cookie-parser')())\n"})
    assert _rules(found) == ["missing-authentication", "missing-csrf-protection"]


def test_express_middleware_and_csurf_silence_findings(tmp_path):
    guarded = EXPRESS.replace("'/delete', (", "'/delete', ensureAuthenticated, (")
    found = _scan(tmp_path, {
        "routes.js": guarded,
        "app.js": "app.use(require('cookie-parser')())\nconst csurf = require('csurf');\n",
    })
    assert found == []


def test_express_route_chain_is_parsed(tmp_path):
    src = "const router = require('express').Router();\nrouter.route('/v1/users')\n  .get(controller.info);\n"
    found = _scan(tmp_path, {"r.js": src})
    assert "missing-authentication" in _rules(found)


def test_http_client_calls_are_not_routes(tmp_path):
    src = "const axios = require('axios');\naxios.post('/delete', {a: 1}, {headers: {}});\n"
    assert _scan(tmp_path, {"c.js": src}) == []


def test_tests_and_node_modules_are_skipped(tmp_path):
    found = _scan(tmp_path, {"tests/app.py": FLASK, "node_modules/x/r.js": EXPRESS})
    assert found == []


def test_run_paths_filters_to_requested_files(tmp_path):
    _scan(tmp_path, {"a.py": FLASK, "b.py": FLASK.replace("/transfer", "/pay")})
    only_a = WebCheckAdapter().run_paths(tmp_path, [tmp_path / "a.py"])
    assert {Path(f.file_path).name for f in only_a} == {"a.py"}


def test_admin_route_with_only_a_login_check_lacks_authorization(tmp_path):
    src = (
        "from flask import Flask\napp = Flask(__name__)\n"
        "@app.route('/admin/users')\n@login_required\ndef users():\n    return 'x'\n"
    )
    assert "missing-authorization" in _rules(_scan(tmp_path, {"a.py": src}))
    with_role = src.replace("@login_required", "@login_required\n@admin_required")
    assert "missing-authorization" not in _rules(_scan(tmp_path / "b", {"a.py": with_role}))


def test_express_object_lookup_without_owner_check(tmp_path):
    bad = (
        "const router = require('express').Router();\n"
        "router.get('/orders/:id', auth, (req, res) => {\n"
        "  Order.findById(req.params.id).then(o => res.json(o));\n"
        "});\n"
    )
    assert "object-access-without-owner-check" in _rules(_scan(tmp_path, {"r.js": bad}))
    good = bad.replace("findById(req.params.id)", "findOne({_id: req.params.id, owner: req.user.id})")
    assert "object-access-without-owner-check" not in _rules(_scan(tmp_path / "b", {"r.js": good}))


IDOR = (
    "from flask import Flask\napp = Flask(__name__)\n"
    "@app.route('/orders/<order_id>')\n"
    "def order(order_id):\n"
    "    return Order.query.get(order_id).to_json()\n"
)


def test_python_record_lookup_by_request_id_without_owner_check(tmp_path):
    assert "object-access-without-owner-check" in _rules(_scan(tmp_path, {"a.py": IDOR}))


def test_python_owner_check_clears_it(tmp_path):
    checked = IDOR.replace(
        "    return Order.query.get(order_id).to_json()",
        "    o = Order.query.get(order_id)\n    if o.owner_id != current_user.id:\n        abort(403)\n    return o.to_json()",
    )
    assert "object-access-without-owner-check" not in _rules(_scan(tmp_path, {"a.py": checked}))


def test_route_without_an_id_or_data_access_is_not_idor(tmp_path):
    plain = IDOR.replace("order_id", "slug").replace("Order.query.get(slug).to_json()", "'ok'")
    assert "object-access-without-owner-check" not in _rules(_scan(tmp_path, {"a.py": plain}))
