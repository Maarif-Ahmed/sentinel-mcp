"""Fixed-rewrite remediation: each transform, its limits, and provenance."""

from __future__ import annotations

import ast

import pytest

from sentinel.rule_fix import RuleTransformRemediator, transform_source
from sentinel.schemas import SecurityFinding


def _f(rule, line, path="a.py", scanner="bandit"):
    return SecurityFinding(
        canonical_id="c", scanner=scanner, rule_id=rule, file_path=path,
        line_start=line, line_end=line, severity="high", confidence="high",
        cwe_id=None, message="m",
    )


def _fix(src, rule, line):
    out = transform_source(src, _f(rule, line))
    assert out is not None
    ast.parse(out[0])
    return out[0]


def test_yaml_load_becomes_safe_load_dropping_loader():
    assert _fix("import yaml\nx = yaml.load(s, Loader=yaml.Loader)\n", "B506", 2) == \
        "import yaml\nx = yaml.safe_load(s)\n"


def test_yaml_text_in_string_untouched():
    assert transform_source('s = "yaml.load(x)"\n', _f("B506", 1)) is None


def test_debug_true_becomes_false():
    assert "debug=False" in _fix("app.run(host='0.0.0.0', debug=True)\n", "B201", 1)


def test_debug_variable_is_left_alone():
    assert transform_source("app.run(debug=flag)\n", _f("B201", 1)) is None


@pytest.mark.parametrize("src,want", [
    ("requests.get(u, verify=False)\n", "requests.get(u)\n"),
    ("requests.get(u, verify=False, timeout=3)\n", "requests.get(u, timeout=3)\n"),
    ("requests.get(verify=False)\n", "requests.get()\n"),
])
def test_verify_false_removed(src, want):
    assert _fix(src, "B501", 1) == want


def test_multiline_call_found_by_spanning_line():
    src = "requests.post(\n    u,\n    verify=False,\n)\n"
    assert "verify" not in _fix(src, "B501", 3)


def test_cookie_flag_added_and_flipped():
    assert _fix("r.set_cookie('a', 'b')\n", "x.cookie-without-secure-flag", 1) == \
        "r.set_cookie('a', 'b', secure=True)\n"
    assert _fix("r.set_cookie('a', 'b', httponly=False)\n",
                "x.cookie-without-httponly-flag", 1) == "r.set_cookie('a', 'b', httponly=True)\n"


def test_cookie_flag_from_variable_not_touched():
    assert transform_source("r.set_cookie('a', secure=s)\n",
                            _f("x.cookie-without-secure-flag", 1)) is None


def test_weak_random_uses_system_random():
    assert _fix("t = random.choice(xs)\n", "B311", 1) == "t = secrets.SystemRandom().choice(xs)\n"


def test_non_ascii_before_call_edits_the_right_place():
    assert _fix("n = 'é'; x = yaml.load(s)\n", "B506", 1) == "n = 'é'; x = yaml.safe_load(s)\n"


def test_unknown_rule_has_no_transform():
    assert transform_source("eval(x)\n", _f("B307", 1)) is None


def test_proposal_is_deterministic_adds_import_and_applies(tmp_path):
    (tmp_path / "a.py").write_text("import random\nt = random.random()\n", encoding="utf-8")
    p = RuleTransformRemediator(tmp_path).generate(_f("B311", 2))
    assert p and p.generated_by == "rule_transform"
    assert p.is_deterministic and not p.requires_developer_action
    assert "+import secrets" in p.patch_diff
    assert "SystemRandom" in p.patch_diff


def test_path_outside_repo_refused(tmp_path):
    outside = tmp_path / "out.py"
    outside.write_text("yaml.load(x)\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    assert RuleTransformRemediator(repo).generate(_f("B506", 1, path="../out.py")) is None
