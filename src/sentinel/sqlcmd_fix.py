"""
Deterministic fixes for SQL injection and shell command injection.

These two are the most common high-severity findings and the ones a language
model is least reliable on: the fix is not one line. A parameterised query
changes the string AND the `execute()` call that consumes it, and a safe
subprocess call changes the string into an argument list. Both are still
mechanical when the code has a recognisable shape, so they are done on the AST
and anything outside that shape is refused rather than guessed at.

SQL (CWE-89)
    cur.execute("... WHERE n = '%s'" % x)            -> cur.execute("... WHERE n = ?", (x,))
    q = f"... LIKE '%{x}%'"; cur.execute(q)          -> q = "... LIKE ?"; cur.execute(q, ("%" + str(x) + "%",))

  Refused (left as a proposal) when
    - the placeholder style cannot be known: it comes from the DB driver
      (sqlite3 uses ?, psycopg2/PyMySQL use %s), found in the file or, failing
      that, the only driver the project imports;
    - a value sits where a parameter cannot go (a table or column name, ORDER BY);
    - the query is built in a way not recognised, is used for anything else
      besides the execute call, or already has parameters.

Command injection (CWE-78)
    subprocess.call("ls %s" % d, shell=True)         -> subprocess.call(["ls", d])
    os.system("convert " + f + " out.png")           -> subprocess.call(["convert", f, "out.png"])

  Refused when the literal text uses any shell feature (pipes, redirects,
  globs, variables, command substitution, chaining), because an argument list
  has no equivalent, or when the whole command comes from a variable.

A value that becomes a single argument cannot add arguments or run a second
command. It can still begin with "-" and be read as an option, which is noted
in the rationale rather than hidden.
"""

from __future__ import annotations

import ast
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

Edit = tuple[int, int, str]
# ("lit", text) or ("expr", source, node)
Part = tuple


# ---------------------------------------------------------------------------
# Decomposing a string-building expression into literal and value parts
# ---------------------------------------------------------------------------


def _seg(source: str, starts: list[int], node: ast.AST) -> str:
    return source[_off(source, starts, node.lineno, node.col_offset): _off(source, starts, node.end_lineno, node.end_col_offset)]


def _line_starts(source: str) -> list[int]:
    out, total = [], 0
    for line in source.splitlines(keepends=True):
        out.append(total)
        total += len(line)
    return out


def _off(source: str, starts: list[int], lineno: int, col: int) -> int:
    line = source.splitlines(keepends=True)[lineno - 1]
    return starts[lineno - 1] + len(line.encode("utf-8")[:col].decode("utf-8", "ignore"))


def _is_str_const(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _flatten_add(node: ast.AST) -> list[ast.AST]:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _flatten_add(node.left) + _flatten_add(node.right)
    return [node]


def _parts(node: ast.AST, source: str, starts: list[int]) -> list[Part] | None:
    """Literal/value parts of a string-building expression, else None."""
    seg = lambda n: _seg(source, starts, n)  # noqa: E731

    if isinstance(node, ast.JoinedStr):
        out: list[Part] = []
        for v in node.values:
            if _is_str_const(v):
                out.append(("lit", v.value))
            elif isinstance(v, ast.FormattedValue):
                if v.format_spec is not None or v.conversion not in (-1, None):
                    return None
                out.append(("expr", seg(v.value), v.value))
            else:
                return None
        return out

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and _is_str_const(node.left):
        text = node.left.value
        right = node.right
        values = list(right.elts) if isinstance(right, ast.Tuple) else [right]
        out = []
        idx = 0
        for piece in re.split(r"(%%|%s|%[-#0 +]*\d*(?:\.\d+)?[a-zA-Z])", text):
            if piece == "%%":
                out.append(("lit", "%"))
            elif piece == "%s":
                if idx >= len(values):
                    return None
                out.append(("expr", seg(values[idx]), values[idx]))
                idx += 1
            elif piece.startswith("%") and len(piece) > 1:
                return None  # %d, %f ...: type-specific, not handled
            elif piece:
                out.append(("lit", piece))
        return out if idx == len(values) else None

    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and _is_str_const(node.func.value)
        and not any(k.arg is None for k in node.keywords)
    ):
        text = node.func.value.value
        out = []
        auto = 0
        used = 0
        for piece in re.split(r"(\{\{|\}\}|\{[^{}]*\})", text):
            if piece == "{{":
                out.append(("lit", "{"))
            elif piece == "}}":
                out.append(("lit", "}"))
            elif piece.startswith("{") and piece.endswith("}") and len(piece) >= 2:
                field = piece[1:-1]
                if ":" in field or "!" in field or "." in field or "[" in field:
                    return None
                if field == "":
                    if auto >= len(node.args):
                        return None
                    target = node.args[auto]
                    auto += 1
                elif field.isdigit():
                    if int(field) >= len(node.args):
                        return None
                    target = node.args[int(field)]
                else:
                    kw = next((k for k in node.keywords if k.arg == field), None)
                    if kw is None:
                        return None
                    target = kw.value
                used += 1
                out.append(("expr", seg(target), target))
            elif piece:
                out.append(("lit", piece))
        return out

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        out = []
        for term in _flatten_add(node):
            if _is_str_const(term):
                out.append(("lit", term.value))
            elif isinstance(term, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)):
                out.append(("expr", seg(term), term))
            else:
                return None
        return out

    return None


def _merge_literals(parts: list[Part]) -> list[Part]:
    merged: list[Part] = []
    for p in parts:
        if p[0] == "lit" and merged and merged[-1][0] == "lit":
            merged[-1] = ("lit", merged[-1][1] + p[1])
        elif p[0] == "lit" and p[1] == "":
            continue
        else:
            merged.append(p)
    return merged


# ---------------------------------------------------------------------------
# Locating the call and the string that feeds it
# ---------------------------------------------------------------------------


def _enclosing_function(tree: ast.AST, node: ast.AST) -> ast.AST | None:
    best = None
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if fn.lineno <= node.lineno <= (fn.end_lineno or fn.lineno) and any(n is node for n in ast.walk(fn)):
                if best is None or fn.lineno > best.lineno:
                    best = fn
    return best


def _resolve_builder(tree: ast.AST, call: ast.Call, arg: ast.AST) -> tuple[ast.AST, ast.Assign | None] | None:
    """The string-building expression feeding *arg*, with its Assign if indirect.

    Indirect use is accepted only when the variable is assigned exactly once in
    the function and read nowhere else: rewriting its value must not change
    anything but the call being fixed.
    """
    if not isinstance(arg, ast.Name):
        return arg, None
    scope = _enclosing_function(tree, call) or tree
    assigns = [
        n for n in ast.walk(scope)
        if isinstance(n, ast.Assign) and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name) and n.targets[0].id == arg.id
    ]
    stores = [
        n for n in ast.walk(scope)
        if isinstance(n, ast.Name) and n.id == arg.id and isinstance(n.ctx, (ast.Store, ast.Del))
    ]
    aug = [n for n in ast.walk(scope) if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name) and n.target.id == arg.id]
    loads = [n for n in ast.walk(scope) if isinstance(n, ast.Name) and n.id == arg.id and isinstance(n.ctx, ast.Load)]
    if len(assigns) != 1 or len(stores) != 1 or aug or len(loads) != 1:
        return None
    if assigns[0].lineno >= call.lineno:
        return None
    return assigns[0].value, assigns[0]


# ---------------------------------------------------------------------------
# SQL
# ---------------------------------------------------------------------------

_DRIVER_STYLE = {
    "sqlite3": "?", "aiosqlite": "?",
    "psycopg2": "%s", "psycopg": "%s", "pymysql": "%s", "MySQLdb": "%s",
    "mysql": "%s", "pg8000": "%s", "mariadb": "?",
    "django": "%s",
}
_PARAM_CONTEXT = re.compile(
    r"(?:=|<|>|!=|<>|\blike|\bilike|\bbetween|\band|\bor|\bvalues\s*\(|\blimit|\boffset|\bwhen|\bthen|\()\s*$|,\s*$",
    re.IGNORECASE,
)
_NOT_PARAM_CONTEXT = re.compile(r"\b(?:from|into|table|join|update|order\s+by|group\s+by|as|on|set\s+\w+\s*=\s*\w+\.)\s*$", re.IGNORECASE)


def _imports_of(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            found.update(a.name.split(".")[0] for a in n.names)
        elif isinstance(n, ast.ImportFrom) and n.module:
            found.add(n.module.split(".")[0])
    return found


def _paramstyle(tree: ast.AST, repo_root: Path | None) -> str | None:
    styles = {_DRIVER_STYLE[m] for m in _imports_of(tree) if m in _DRIVER_STYLE}
    if len(styles) == 1:
        return styles.pop()
    if styles or repo_root is None:
        return None
    # No driver in this file: use the project's only one.
    project: set[str] = set()
    for path in list(repo_root.rglob("*.py"))[:400]:
        if any(p in {"node_modules", ".venv", "venv", "site-packages", "tests", "test"} for p in path.parts):
            continue
        try:
            project |= {_DRIVER_STYLE[m] for m in _imports_of(ast.parse(path.read_text(encoding="utf-8", errors="replace"))) if m in _DRIVER_STYLE}
        except (SyntaxError, ValueError, OSError):
            continue
        if len(project) > 1:
            return None
    return project.pop() if len(project) == 1 else None


def _build_parameterised(parts: list[Part], style: str) -> tuple[str, list[str]] | None:
    """Template with placeholders, and the parameter expressions, or None."""
    parts = _merge_literals(parts)
    template: list[str] = []
    params: list[str] = []
    in_quote = False
    region: list[Part] = []        # pieces inside the current '...' region
    region_prefix = ""             # SQL text before the opening quote

    def text_so_far() -> str:
        return "".join(template)

    named = style == "named"

    def esc(t: str) -> str:
        return t.replace("%", "%%") if style == "%s" else t

    def placeholder() -> str:
        return f":p{len(params)}" if named else style

    def flush_region() -> bool:
        nonlocal region
        pieces: list[str] = []
        exprs = [p for p in region if p[0] == "expr"]
        if exprs:
            for p in region:
                pieces.append(repr(p[1]) if p[0] == "lit" else (p[1] if len(region) == 1 else f"str({p[1]})"))
            template.append(placeholder())
            params.append(" + ".join(pieces) if len(pieces) > 1 else pieces[0])
        else:
            lit = "".join(p[1] for p in region)
            template.append(esc("'" + lit + "'"))
        region = []
        return True

    for part in parts:
        if part[0] == "lit":
            text = part[1]
            i = 0
            while i < len(text):
                ch = text[i]
                if ch == "'":
                    if not in_quote:
                        # Opening quote: SQL before it decides if a value is allowed here.
                        in_quote, region, region_prefix = True, [], text_so_far()
                    else:
                        in_quote = False
                        had_expr = any(p[0] == "expr" for p in region)
                        if had_expr and (_NOT_PARAM_CONTEXT.search(region_prefix) or not _PARAM_CONTEXT.search(region_prefix)):
                            return None
                        flush_region()
                    i += 1
                    continue
                if in_quote:
                    j = text.find("'", i)
                    chunk = text[i:] if j == -1 else text[i:j]
                    region.append(("lit", chunk))
                    i += len(chunk)
                else:
                    j = text.find("'", i)
                    chunk = text[i:] if j == -1 else text[i:j]
                    template.append(esc(chunk))
                    i += len(chunk)
        else:
            if in_quote:
                region.append(part)
            else:
                before = text_so_far()
                if _NOT_PARAM_CONTEXT.search(before) or not _PARAM_CONTEXT.search(before):
                    return None
                template.append(placeholder())
                params.append(part[1])
    if in_quote:
        return None
    return "".join(template), params


def _sql_edits(source: str, tree: ast.AST, line: int, repo_root: Path | None) -> tuple[list[Edit], str] | None:
    starts = _line_starts(source)
    dbapi_style = _paramstyle(tree, repo_root)
    for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
        if not (isinstance(call.func, ast.Attribute) and call.func.attr in {"execute", "raw"}):
            continue
        if len(call.args) != 1 or call.keywords:
            continue  # already has parameters, or a shape we do not know
        arg = call.args[0]
        # SQLAlchemy: execute(text(<sql>)) binds by name.
        wrapper = None
        if (
            isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) and arg.func.id == "text"
            and len(arg.args) == 1 and not arg.keywords
        ):
            wrapper, arg = arg, arg.args[0]
        style = "named" if wrapper is not None else dbapi_style
        if style is None:
            continue
        resolved = _resolve_builder(tree, wrapper or call, arg)
        if resolved is None:
            continue
        builder, _assign = resolved
        lo = min(builder.lineno, call.lineno)
        hi = max(builder.end_lineno or builder.lineno, call.end_lineno or call.lineno)
        if not lo <= line <= hi:
            continue
        parts = _parts(builder, source, starts)
        if parts is None or not any(p[0] == "expr" for p in parts):
            continue
        built = _build_parameterised(parts, style)
        if built is None or not built[1]:
            continue
        template, params = built
        b_start = _off(source, starts, builder.lineno, builder.col_offset)
        b_end = _off(source, starts, builder.end_lineno, builder.end_col_offset)
        if style == "named":
            bound = "{" + ", ".join(f'"p{i}": {e}' for i, e in enumerate(params)) + "}"
            # text(...) is the call's only argument; the values go to execute().
            after = _off(source, starts, call.args[0].end_lineno, call.args[0].end_col_offset)
            extra = ", " + bound
        else:
            after = _off(source, starts, call.args[0].end_lineno, call.args[0].end_col_offset)
            extra = ", " + "(" + ", ".join(params) + ("," if len(params) == 1 else "") + ")"
        return [(b_start, b_end, repr(template)), (after, after, extra)], "sql"
    return None


# ---------------------------------------------------------------------------
# Shell commands
# ---------------------------------------------------------------------------

_SHELL_META = re.compile(r"[|&;<>()$`*?~\n\\{}\[\]!#]")
_SUBPROCESS_FUNCS = {"call", "run", "check_call", "check_output", "Popen"}


def _argv_from_parts(parts: list[Part]) -> list[str] | None:
    """argv element sources, or None when the string uses shell features."""
    parts = _merge_literals(parts)
    sentinel = lambda i: f"SNTL{i}XX"  # noqa: E731
    exprs: list[str] = []
    text = ""
    for p in parts:
        if p[0] == "lit":
            if _SHELL_META.search(p[1]):
                return None
            text += p[1]
        else:
            text += sentinel(len(exprs))
            exprs.append(p[1])
    if not exprs:
        return None
    try:
        tokens = shlex.split(text)
    except ValueError:
        return None
    if not tokens:
        return None
    argv: list[str] = []
    for tok in tokens:
        built: list[str] = []
        for piece in re.split(r"(SNTL\d+XX)", tok):
            m = re.fullmatch(r"SNTL(\d+)XX", piece)
            if m:
                built.append(exprs[int(m.group(1))])
            elif piece:
                built.append(repr(piece))
        only_value = len(built) == 1 and re.fullmatch(r"SNTL\d+XX", tok) is not None
        if len(built) == 1:
            argv.append(built[0])
        else:
            # A token mixing text and values: build it as one string argument.
            argv.append(" + ".join(b if b.startswith(("'", '"')) else f"str({b})" for b in built))
        del only_value
    # The first token must be a program name, not a value.
    if argv[0] in exprs:
        return None
    return argv


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _cmd_edits(source: str, tree: ast.AST, line: int) -> tuple[list[Edit], str] | None:
    starts = _line_starts(source)
    for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
        name = _dotted(call.func)
        is_system = name in {"os.system"}
        is_sub = name.startswith("subprocess.") and name.split(".", 1)[1] in _SUBPROCESS_FUNCS
        if not (is_system or is_sub) or not call.args:
            continue
        shell_kw = next((k for k in call.keywords if k.arg == "shell"), None)
        if is_sub and not (shell_kw and isinstance(shell_kw.value, ast.Constant) and shell_kw.value.value is True):
            continue
        resolved = _resolve_builder(tree, call, call.args[0])
        if resolved is None:
            continue
        builder, _assign = resolved
        lo = min(builder.lineno, call.lineno)
        hi = max(builder.end_lineno or builder.lineno, call.end_lineno or call.lineno)
        if not lo <= line <= hi:
            continue
        parts = _parts(builder, source, starts)
        if parts is None:
            continue
        argv = _argv_from_parts(parts)
        if argv is None:
            continue
        a0 = call.args[0]
        direct = a0 is builder
        argv_src = "[" + ", ".join(argv) + "]"
        edits: list[Edit] = []
        if direct:
            target = a0
        else:
            target = builder
        t_start = _off(source, starts, target.lineno, target.col_offset)
        t_end = _off(source, starts, target.end_lineno, target.end_col_offset)
        if is_system and direct:
            c_start = _off(source, starts, call.lineno, call.col_offset)
            c_end = _off(source, starts, call.end_lineno, call.end_col_offset)
            edits.append((c_start, c_end, f"subprocess.call({argv_src})"))
        else:
            edits.append((t_start, t_end, argv_src))
            if is_system:
                f_start = _off(source, starts, call.func.lineno, call.func.col_offset)
                f_end = _off(source, starts, call.func.end_lineno, call.func.end_col_offset)
                edits.append((f_start, f_end, "subprocess.call"))
        if shell_kw is not None:
            s_start = _off(source, starts, shell_kw.lineno, shell_kw.col_offset)
            s_end = _off(source, starts, shell_kw.end_lineno, shell_kw.end_col_offset)
            before = s_start
            while before > 0 and source[before - 1] in " \t":
                before -= 1
            if before > 0 and source[before - 1] == ",":
                edits.append((before - 1, s_end, ""))
            else:
                after = s_end
                while after < len(source) and source[after] in " \t":
                    after += 1
                if after < len(source) and source[after] == ",":
                    after += 1
                    while after < len(source) and source[after] in " \t":
                        after += 1
                edits.append((s_start, after, ""))
        return edits, "cmd"
    return None


# ---------------------------------------------------------------------------
# Public entry
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SqlCmdResult:
    source: str
    kind: str  # "sql" | "cmd"


def _apply(text: str, edits: list[Edit]) -> str:
    for start, end, repl in sorted(edits, reverse=True):
        text = text[:start] + repl + text[end:]
    return text


def transform(source: str, kind: str, line: int, repo_root: Path | None = None) -> SqlCmdResult | None:
    """Rewrite the SQL or shell call at *line*, or None when it is not safe to."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    found = _sql_edits(source, tree, line, repo_root) if kind == "sql" else _cmd_edits(source, tree, line)
    if found is None:
        return None
    edits, k = found
    patched = _apply(source, edits)
    try:
        ast.parse(patched)
    except SyntaxError:
        return None
    return SqlCmdResult(patched, k)
