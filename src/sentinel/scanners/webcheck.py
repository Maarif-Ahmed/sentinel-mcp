"""
Project-level web checks: missing CSRF protection and missing authentication.

These are weaknesses of *absence*. No single line is wrong; the defect is that
something which should exist does not, and "does not exist" is a statement
about the whole project. A per-file pattern engine cannot make it: whether a
route needs a CSRF token depends on whether any CSRF middleware is installed
anywhere in the application.

The checks parse source (Python with `ast`, JavaScript with a bracket-aware
scan); nothing in the repository is imported or executed. They run in-process
rather than as a subprocess because there is no external tool to call.

Judgement is explicit and deliberately conservative, since both classes are
easy to over-report:

CSRF (CWE-352) is reported for a state-changing route only when
  - the project uses cookies or sessions at all (a pure bearer-token API is
    not forgeable cross-site), and
  - no CSRF protection is installed anywhere in the project, and
  - the route is not itself guarded by token/JWT auth.

Missing authentication (CWE-306) is reported for a route only when
  - it changes state, or its path is plainly sensitive (admin, account,
    delete, payment, ...), and
  - it is not a public-by-design path (login, register, health, static, ...), and
  - nothing about it looks like an auth check: no auth-named decorator,
    middleware or dependency, no session/user lookup, no call to a function
    with an auth-like name.

Access control adds two more, both low confidence:
  - missing authorization (CWE-862): an admin-style path guarded only by a
    login check, with no role, permission or ownership evidence;
  - object access without an owner check (CWE-639) in Express handlers: a
    record fetched or changed by a request identifier with no reference to the
    caller. (Python is covered by the Semgrep taint rule of the same name.)

Findings are low confidence. They say "this looks unguarded", not "this is
exploitable", and a reviewer is expected to confirm.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from sentinel.scanners.base import ScannerAdapter
from sentinel.schemas import RawFinding

_SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "env", "dist", "build", "coverage",
    "__pycache__", "site-packages", "vendor", "static", ".tox", "migrations",
    "test", "tests", "__tests__", "spec", "e2e", "docs",
}
_MAX_BYTES = 1_000_000

_STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}

_AUTH_WORD = re.compile(
    r"login|auth|token|jwt|permission|require|protect|role|admin_only|secure|"
    r"verify|session|guard|credential|oauth|bearer|passport|ensure|is_?logged|"
    r"signed_in|current_user|api_?key",
    re.IGNORECASE,
)
_TOKEN_AUTH = re.compile(r"token|jwt|bearer|api_?key|oauth", re.IGNORECASE)
_PUBLIC_PATH = re.compile(
    r"^/?$|login|log-in|signin|sign-in|signup|sign-up|register|logout|log-out|"
    r"reset|forgot|health|ping|status|static|favicon|docs|openapi|robots|about|"
    r"contact|index|home|oauth|callback|webhook|public|metrics|verify-email|"
    r"activate|captcha|version|swagger",
    re.IGNORECASE,
)
_SENSITIVE_PATH = re.compile(
    r"admin|account|profile|user|delete|remove|update|edit|settings|dashboard|"
    r"private|internal|manage|order|payment|transfer|export|debug|config|"
    r"password|upload|backup|secret|invoice|balance|message|notebook|api",
    re.IGNORECASE,
)
_PY_COOKIE_USE = re.compile(
    r"\bsession\b|flask_login|login_user|set_cookie|request\.cookies|"
    r"SessionMiddleware|SECRET_KEY",
)
_PY_CSRF_PROTECTION = re.compile(
    r"CSRFProtect|flask_wtf|flask_seasurf|SeaSurf|fastapi_csrf_protect|"
    r"starlette_csrf|CsrfViewMiddleware|csrf_protect|csrf_token|validate_csrf",
)
_JS_COOKIE_USE = re.compile(
    r"cookie-parser|cookieParser|express-session|cookie-session|req\.session|"
    r"res\.cookie|req\.cookies|passport\.session|connect\.sid",
)
_JS_CSRF_PROTECTION = re.compile(
    r"csurf|csrf-csrf|csrf-sync|lusca|csrfProtection|csrf\(|_csrf|xsrf",
    re.IGNORECASE,
)
_JS_ROUTER_OBJECT = re.compile(r"^(?:app|router|routes?|api|server|\w*[Rr]outer|\w*[Aa]pp)$")
_JS_METHODS = ("get", "post", "put", "delete", "patch", "all")


_ROLE_WORD = re.compile(
    r"admin|role|permission|is_staff|is_superuser|has_perm|can_|privilege|scope|"
    r"policy|acl|rbac|superuser|moderator|owner",
    re.IGNORECASE,
)
_ADMIN_PATH = re.compile(r"admin|manage|role|privilege|superuser|moderat|all-users|users/all", re.IGNORECASE)
_JS_OWNER_USE = re.compile(
    r"req\.(?:user|session|auth)|res\.locals\.user|userId|user_id|ownerId|owner|"
    r"currentUser|isOwner|decoded|jwt|token",
    re.IGNORECASE,
)
_JS_ID_USE = re.compile(r"req\.(?:params|query|body)\.\w*(?:id|Id|ID)\b|req\.params\b")
_JS_DATA_CALL = re.compile(
    r"findById|findOne|findByPk|findOneAnd|findByIdAnd|deleteOne|deleteMany|updateOne|"
    r"\.destroy\(|\.query\(|\.get\(\s*req|\.run\(|\.all\(|\.exec\(",
)


@dataclass
class _Route:
    file: Path
    line: int
    method_set: set[str]
    path: str
    guarded_by_token: bool
    looks_authenticated: bool
    has_role_evidence: bool = False
    idor_candidate: bool = False


def _iter_files(repo: Path, suffixes: tuple[str, ...]):
    for path in sorted(repo.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in suffixes:
            continue
        try:
            rel = path.relative_to(repo)
        except ValueError:
            continue
        if any(part in _SKIP_DIRS for part in rel.parts[:-1]):
            continue
        if path.name.endswith((".min.js", ".test.js", ".spec.js", ".test.ts", ".spec.ts")):
            continue
        try:
            if path.stat().st_size > _MAX_BYTES:
                continue
        except OSError:
            continue
        yield path


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


# --------------------------------------------------------------------------
# Python
# --------------------------------------------------------------------------


def _decorator_name(node: ast.expr) -> str:
    target = node.func if isinstance(node, ast.Call) else node
    parts: list[str] = []
    while isinstance(target, ast.Attribute):
        parts.append(target.attr)
        target = target.value
    if isinstance(target, ast.Name):
        parts.append(target.id)
    return ".".join(reversed(parts))


def _route_methods(decorator: ast.expr) -> tuple[set[str], str] | None:
    """(methods, path) when *decorator* registers an HTTP route, else None."""
    if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
        return None
    attr = decorator.func.attr
    path = ""
    if decorator.args and isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str):
        path = decorator.args[0].value
    if attr in {"get", "post", "put", "delete", "patch"}:
        return {attr.upper()}, path
    if attr in {"route", "api_route", "add_url_rule"}:
        methods = {"GET"}
        for kw in decorator.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                found = {
                    e.value.upper() for e in kw.value.elts
                    if isinstance(e, ast.Constant) and isinstance(e.value, str)
                }
                if found:
                    methods = found
        return methods, path
    return None


def _body_looks_authenticated(fn: ast.AST) -> bool:
    for node in _body_nodes(fn):
        if isinstance(node, ast.Name) and node.id in {"session", "current_user"}:
            return True
        if isinstance(node, ast.Attribute):
            if node.attr in {"session", "user", "current_user", "authorization", "auth"} and isinstance(
                node.value, (ast.Name, ast.Attribute)
            ):
                return True
        if isinstance(node, ast.Call):
            name = _decorator_name(node)
            if name and _AUTH_WORD.search(name.rsplit(".", 1)[-1]):
                return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value.lower() in {"authorization", "x-api-key", "x-auth-token", "token", "api_key"}:
                return True
    return False


def _body_nodes(fn: ast.AST):
    """Nodes inside the function body, not its decorators or signature: the
    route decorator's own path string ('/admin/users') is not evidence."""
    for stmt in getattr(fn, "body", []):
        yield from ast.walk(stmt)


def _body_mentions(fn: ast.AST, pattern: re.Pattern[str]) -> bool:
    for node in _body_nodes(fn):
        name = None
        if isinstance(node, ast.Name):
            name = node.id
        elif isinstance(node, ast.Attribute):
            name = node.attr
        elif isinstance(node, ast.arg):
            name = node.arg
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            name = node.value
        if name and pattern.search(name):
            return True
    return False


def _params_use_auth_dependency(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    defaults = [*fn.args.defaults, *[d for d in fn.args.kw_defaults if d is not None]]
    for default in defaults:
        if isinstance(default, ast.Call):
            callee = _decorator_name(default)
            if callee.rsplit(".", 1)[-1] in {"Depends", "Security"}:
                text = ast.unparse(default)
                if _AUTH_WORD.search(text):
                    return True
    return False


_ID_NAME = re.compile(r"(?:^|_)(?:id|pk|uid|uuid)$|^id[_a-z]*$", re.IGNORECASE)
_OWNER_NAME = re.compile(
    r"current_user|^user$|identity|owner|^session$|request_user|authenticated|^auth$|^me$",
    re.IGNORECASE,
)
_DATA_CALL = re.compile(r"query|objects|execute|cursor|\bdb\b|\.get_or_404|first_or_404|find_one|collection|conn\.")


def _idor_candidate(fn: ast.AST, route_path: str) -> bool:
    """Record access by a caller-supplied id with no sign of an ownership check."""
    args = [a.arg for a in fn.args.args] if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) else []
    path_vars = re.findall(r"<(?:\w+:)?(\w+)>|\{(\w+)\}", route_path)
    names = args + [n for pair in path_vars for n in pair if n]
    if not any(_ID_NAME.search(n) for n in names):
        return False
    touches_data = any(
        isinstance(n, ast.Call) and _DATA_CALL.search(ast.unparse(n.func))
        for n in ast.walk(fn)
    )
    if not touches_data:
        return False
    return not (_body_looks_authenticated(fn) or _body_mentions(fn, _OWNER_NAME))


def _python_routes(path: Path, source: str) -> list[_Route]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return []
    routes: list[_Route] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        found = None
        others: list[str] = []
        for deco in node.decorator_list:
            parsed = _route_methods(deco)
            if parsed and found is None:
                found = parsed
            else:
                others.append(_decorator_name(deco))
        if found is None:
            continue
        methods, route_path = found
        deco_text = " ".join(others)
        guarded = bool(_TOKEN_AUTH.search(deco_text)) or _params_use_auth_dependency(node)
        authed = (
            bool(_AUTH_WORD.search(deco_text))
            or _params_use_auth_dependency(node)
            or _body_looks_authenticated(node)
        )
        role = bool(_ROLE_WORD.search(deco_text)) or _body_mentions(node, _ROLE_WORD)
        routes.append(_Route(
            path, node.lineno, methods, route_path, guarded, authed, role,
            idor_candidate=_idor_candidate(node, route_path),
        ))
    return routes


# --------------------------------------------------------------------------
# JavaScript / TypeScript
# --------------------------------------------------------------------------


def _matching_paren(text: str, open_index: int, limit: int = 6000) -> int | None:
    """Index of the ')' closing the '(' at *open_index*, skipping strings."""
    depth, i, end = 0, open_index, min(len(text), open_index + limit)
    quote: str | None = None
    while i < end:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"`":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


_JS_DIRECT = re.compile(
    r"(?P<obj>[\w$.]+)\.(?P<method>get|post|put|delete|patch|all)\(\s*(?P<q>['\"`])(?P<path>[^'\"`]*)(?P=q)\s*,"
)
_JS_CHAIN_HEAD = re.compile(r"(?P<obj>[\w$.]+)\.route\(\s*(?P<q>['\"`])(?P<path>[^'\"`]*)(?P=q)\s*\)")
_JS_CHAIN_LINK = re.compile(r"\s*\.(?P<method>get|post|put|delete|patch|all)\(")
_JS_AUTH_USE = re.compile(
    r"req\.(?:user|session|isAuthenticated|auth|headers\.authorization)|"
    r"authorization|isLoggedIn|isAuthenticated|passport|jwt|token|verify|ensure|protect|"
    r"requireAuth|authenticate|auth",
    re.IGNORECASE,
)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _javascript_routes(path: Path, source: str) -> list[_Route]:
    routes: list[_Route] = []

    def add(obj: str, method: str, route_path: str, args: str, index: int) -> None:
        if not _JS_ROUTER_OBJECT.match(obj.rsplit(".", 1)[-1]):
            return
        verb = method.upper()
        methods = _STATE_CHANGING | {"GET"} if verb == "ALL" else {verb}
        routes.append(_Route(
            path, _line_of(source, index), methods, route_path,
            guarded_by_token=bool(_TOKEN_AUTH.search(args)),
            looks_authenticated=bool(_JS_AUTH_USE.search(args)),
            has_role_evidence=bool(_ROLE_WORD.search(args)),
            idor_candidate=bool(
                (_JS_ID_USE.search(args) or re.search(r":\w*id\b", route_path, re.IGNORECASE))
                and _JS_DATA_CALL.search(args)
                and not _JS_OWNER_USE.search(args)
            ),
        ))

    for match in _JS_DIRECT.finditer(source):
        open_idx = source.index("(", match.start() + len(match.group("obj")))
        close = _matching_paren(source, open_idx)
        args = source[match.end(): close if close else match.end() + 1500]
        add(match.group("obj"), match.group("method"), match.group("path"), args, match.start())

    for head in _JS_CHAIN_HEAD.finditer(source):
        pos = head.end()
        while True:
            link = _JS_CHAIN_LINK.match(source, pos)
            if not link:
                break
            open_idx = link.end() - 1
            close = _matching_paren(source, open_idx)
            if close is None:
                break
            args = source[open_idx + 1: close]
            add(head.group("obj"), link.group("method"), head.group("path"), args, link.start())
            pos = close + 1
    return routes


# --------------------------------------------------------------------------
# Adapter
# --------------------------------------------------------------------------


class WebCheckAdapter(ScannerAdapter):
    """Project-level checks for missing CSRF protection and missing auth."""

    @property
    def name(self) -> str:
        return "webcheck"

    def is_available(self) -> bool:
        return True

    def run(self, repo_path: Path) -> list[RawFinding]:
        repo = Path(repo_path).resolve()
        findings: list[RawFinding] = []

        py_sources = {p: s for p in _iter_files(repo, (".py",)) if (s := _read(p)) is not None}
        js_sources = {
            p: s for p in _iter_files(repo, (".js", ".mjs", ".cjs", ".ts"))
            if (s := _read(p)) is not None
        }
        manifest = _read(repo / "package.json") or ""

        py_text = "\n".join(py_sources.values())
        js_text = "\n".join(js_sources.values()) + "\n" + manifest

        py_cookies = bool(_PY_COOKIE_USE.search(py_text))
        py_csrf = bool(_PY_CSRF_PROTECTION.search(py_text))
        js_cookies = bool(_JS_COOKIE_USE.search(js_text)) or bool(_JS_COOKIE_USE.search(manifest))
        js_csrf = bool(_JS_CSRF_PROTECTION.search(js_text))

        py_routes = [r for p, s in py_sources.items() for r in _python_routes(p, s)]
        js_routes = [r for p, s in js_sources.items() for r in _javascript_routes(p, s)]

        for route in py_routes:
            self._check(route, findings, cookies=py_cookies, csrf_installed=py_csrf, check_csrf=True)
        seen: set[tuple[Path, int, str]] = set()
        for route in js_routes:
            key = (route.file, route.line, route.path)
            if key in seen:
                continue
            seen.add(key)
            self._check(route, findings, cookies=js_cookies, csrf_installed=js_csrf, check_csrf=True)

        return findings

    def run_paths(self, repo_path: Path, paths: list[Path]) -> list[RawFinding]:
        wanted = {Path(p).resolve() for p in paths}
        return [f for f in self.run(repo_path) if Path(f.file_path).resolve() in wanted]

    @staticmethod
    def _check(
        route: _Route,
        out: list[RawFinding],
        *,
        cookies: bool,
        csrf_installed: bool,
        check_csrf: bool,
    ) -> None:
        state_changing = bool(route.method_set & _STATE_CHANGING)

        if check_csrf and state_changing and cookies and not csrf_installed and not route.guarded_by_token:
            out.append(RawFinding(
                scanner="webcheck",
                rule_id="sentinel.webcheck.missing-csrf-protection",
                file_path=str(route.file),
                line_start=route.line, line_end=route.line,
                severity="medium", confidence="low",
                message=(
                    "This route changes state and the application uses cookies or sessions, "
                    "but no CSRF protection is installed anywhere in the project."
                ),
                cwe_id="CWE-352",
                extra={"path": route.path, "methods": sorted(route.method_set)},
            ))

        # Signed in, but nothing says the caller may do *this*: an admin-style
        # path with login-only protection.
        if (
            route.looks_authenticated
            and not route.has_role_evidence
            and _ADMIN_PATH.search(route.path)
        ):
            out.append(RawFinding(
                scanner="webcheck",
                rule_id="sentinel.webcheck.missing-authorization",
                file_path=str(route.file),
                line_start=route.line, line_end=route.line,
                severity="medium", confidence="low",
                message=(
                    "This administrative route checks that the caller is signed in but "
                    "shows no role, permission or ownership check."
                ),
                cwe_id="CWE-862",
                extra={"path": route.path, "methods": sorted(route.method_set)},
            ))

        if route.idor_candidate:
            out.append(RawFinding(
                scanner="webcheck",
                rule_id="sentinel.webcheck.object-access-without-owner-check",
                file_path=str(route.file),
                line_start=route.line, line_end=route.line,
                severity="medium", confidence="low",
                message=(
                    "A record is looked up or changed by an identifier from the request, "
                    "with no check that it belongs to the caller."
                ),
                cwe_id="CWE-639",
                extra={"path": route.path, "methods": sorted(route.method_set)},
            ))

        sensitive = state_changing or bool(_SENSITIVE_PATH.search(route.path))
        if (
            sensitive
            and not _PUBLIC_PATH.search(route.path)
            and not route.looks_authenticated
        ):
            out.append(RawFinding(
                scanner="webcheck",
                rule_id="sentinel.webcheck.missing-authentication",
                file_path=str(route.file),
                line_start=route.line, line_end=route.line,
                severity="medium", confidence="low",
                message=(
                    "This route is reachable without any visible authentication: no "
                    "auth decorator, middleware or dependency, and no session or user lookup."
                ),
                cwe_id="CWE-306",
                extra={"path": route.path, "methods": sorted(route.method_set)},
            ))
