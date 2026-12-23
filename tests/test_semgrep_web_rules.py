"""Behavioural tests for the template, CSRF and framework-XSS Semgrep rules.

Real Semgrep over small fixtures, both directions: what must be flagged and
the safe form of the same thing that must not be. Fixtures live in the repo
root (not tests/, which Semgrep ignores, and not Temp, which is slow here).
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from sentinel.scanners.semgrep import SemgrepAdapter

pytestmark = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep is not installed"
)

FIXTURES: dict[str, str] = {
    "safe_filter.html": "<p>{{ user.bio | safe }}</p>\n",
    "escaped.html": "<p>{{ user.bio }}</p>\n",
    "autoescape_off.html": "{% autoescape off %}<p>{{ x }}</p>{% endautoescape %}\n",
    "unescaped.ejs": "<h2>Results for: <%- query %></h2>\n",
    "escaped.ejs": "<h2>Results for: <%= query %></h2>\n",
    "include.ejs": "<%- include('header') %>\n<%- layout('main') %>\n",
    "triple.hbs": "<p>{{{ body }}}</p>\n",
    "inline_script.html": "<script>out.innerHTML += '<b>' + data + '</b>';</script>\n",
    "csrf_exempt.py": (
        "from django.views.decorators.csrf import csrf_exempt\n"
        "@csrf_exempt\n"
        "def pay(request):\n"
        "    return None\n"
    ),
    "plain_view.py": "def pay(request):\n    return None\n",
    "mark_safe_bad.py": (
        "from django.utils.safestring import mark_safe\n"
        "def v(request):\n"
        "    return mark_safe(request.GET.get('x'))\n"
    ),
    "mark_safe_literal.py": (
        "from django.utils.safestring import mark_safe\n"
        "def v(request):\n"
        "    return mark_safe('<b>static</b>')\n"
    ),
    "django_xss_bad.py": (
        "from django.http import HttpResponse\n"
        "def v(request):\n"
        "    name = request.GET.get('name')\n"
        "    return HttpResponse('<h1>' + name + '</h1>')\n"
    ),
    "django_xss_escaped.py": (
        "from django.http import HttpResponse\n"
        "from django.utils.html import escape\n"
        "def v(request):\n"
        "    name = escape(request.GET.get('name'))\n"
        "    return HttpResponse('<h1>' + name + '</h1>')\n"
    ),
    "tornado_xss_bad.py": (
        "import tornado.web\n"
        "class H(tornado.web.RequestHandler):\n"
        "    def get(self):\n"
        "        self.write('<p>' + self.get_argument('q') + '</p>')\n"
    ),
    "express_xss_bad.js": (
        "const express = require('express');\n"
        "const app = express();\n"
        "app.get('/s', (req, res) => { res.send('<p>' + req.query.q + '</p>'); });\n"
    ),
    "express_xss_escaped.js": (
        "const express = require('express');\n"
        "const escapeHtml = require('escape-html');\n"
        "const app = express();\n"
        "app.get('/s', (req, res) => { res.send('<p>' + escapeHtml(req.query.q) + '</p>'); });\n"
    ),
    "ssrf_bad.py": (
        "import requests\n"
        "from flask import request\n"
        "def v():\n"
        "    return requests.get(request.args.get('url')).text\n"
    ),
    "ssrf_django.py": (
        "import urllib.request\n"
        "def v(request):\n"
        "    return urllib.request.urlopen(request.GET['u']).read()\n"
    ),
    "ssrf_fixed_host.py": (
        "import requests\n"
        "from flask import request\n"
        "def v():\n"
        "    return requests.get('https://api.example.com/', params={'q': request.args.get('q')}).text\n"
    ),
    "ssrf_helper.py": (
        "from urllib.request import urlopen\n"
        "def download(url):\n"
        "    with urlopen(url) as r:\n"
        "        return r.read()\n"
    ),
    "ssrf_wtform.py": (
        "import requests\n"
        "def v(form):\n"
        "    url = form.url.data\n"
        "    return requests.get(url, timeout=2).text\n"
    ),
    "ssrf_bad.js": (
        "const axios = require('axios');\n"
        "app.get('/p', async (req, res) => { const r = await axios.get(req.query.url); res.send(r.data); });\n"
    ),
    "ssrf_literal.js": (
        "const axios = require('axios');\n"
        "app.get('/p', async (req, res) => { const r = await axios.get('https://api.example.com/x'); res.json(r.data); });\n"
    ),
    "innerhtml_bad.js": "function show(el, data) { el.innerHTML = data; }\n",
    "innerhtml_literal.js": "function show(el) { el.innerHTML = '<b>hi</b>'; }\n",
}


@pytest.fixture(scope="module")
def scan() -> list:
    root = Path(__file__).resolve().parent.parent / "_semgrep_web_fixtures"
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir()
    try:
        for name, body in FIXTURES.items():
            (root / name).write_text(body, encoding="utf-8")
        yield SemgrepAdapter().run(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)


@pytest.fixture(scope="module")
def hits(scan) -> dict[str, set[str]]:
    by_file: dict[str, set[str]] = {name: set() for name in FIXTURES}
    for finding in scan:
        by_file[Path(finding.file_path).name].add(finding.rule_id.split(".")[-1])
    return by_file


@pytest.mark.parametrize("fixture,rule", [
    ("safe_filter.html", "safe-filter"),
    ("autoescape_off.html", "autoescape-off"),
    ("unescaped.ejs", "ejs-unescaped-output"),
    ("triple.hbs", "triple-brace"),
    ("inline_script.html", "innerhtml-concatenation"),
    ("csrf_exempt.py", "django-csrf-exempt"),
    ("mark_safe_bad.py", "django-mark-safe"),
    ("django_xss_bad.py", "xss-framework-response"),
    ("tornado_xss_bad.py", "xss-framework-response"),
    ("express_xss_bad.js", "reflected-xss"),
    ("innerhtml_bad.js", "innerhtml-dynamic"),
    ("ssrf_bad.py", "ssrf"),
    ("ssrf_django.py", "ssrf"),
    ("ssrf_bad.js", "ssrf"),
    ("ssrf_helper.py", "ssrf-url-parameter"),
    ("ssrf_wtform.py", "ssrf"),
])
def test_vulnerable_form_is_flagged(hits, fixture, rule):
    assert rule in hits[fixture], f"{fixture} should trigger {rule}, got {hits[fixture]}"


@pytest.mark.parametrize("fixture", [
    "escaped.html", "escaped.ejs", "include.ejs", "plain_view.py",
    "mark_safe_literal.py", "django_xss_escaped.py", "express_xss_escaped.js",
    "innerhtml_literal.js", "ssrf_fixed_host.py", "ssrf_literal.js",
])
def test_safe_form_is_not_flagged(hits, fixture):
    assert hits[fixture] == set(), f"{fixture} must be clean, got {hits[fixture]}"


def test_template_findings_carry_xss_cwe(scan):
    tpl = [f for f in scan if ".template." in f.rule_id]
    assert tpl and {f.cwe_id for f in tpl} == {"CWE-79"}
    # Explicit switches (autoescape off) are medium; value-level ones are low.
    assert {f.confidence for f in tpl} <= {"low", "medium"}
    assert {f.confidence for f in tpl if f.rule_id.endswith("safe-filter")} == {"low"}
