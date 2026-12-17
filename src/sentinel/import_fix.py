"""
Deterministic import insertion for grounded patches.

The grounded patch path constrains the model to one replacement line, which
removes hallucination but also removes any way to add the import that line
needs. Measured on five cases, three were incomplete for exactly that reason:
shlex.quote without `import shlex`, json.loads without `import json`.

Adding the import is mechanical — the AST says which modules a file already
imports and where the import block ends — so it is done here rather than
asked of a model.

Only standard-library modules on an explicit allowlist are inserted. A
missing third-party import is a dependency decision, not a formatting one,
and guessing at it would be exactly the kind of invention the grounded path
exists to prevent.
"""

from __future__ import annotations

import ast

# Modules a security fix plausibly introduces. Restricted on purpose: the
# allowlist is what stops an unresolvable name turning into a fabricated
# import statement.
ALLOWED_IMPORTS = frozenset({
    "ast",
    "base64",
    "hashlib",
    "hmac",
    "html",
    "json",
    "logging",
    "os",
    "pathlib",
    "re",
    "secrets",
    "shlex",
    "shutil",
    "subprocess",
    "tempfile",
    "uuid",
})


def imported_names(tree: ast.AST) -> set[str]:
    """Every name the module already binds through an import."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add((alias.asname or alias.name).split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                names.add(alias.asname or alias.name)
            if node.module:
                names.add(node.module.split(".")[0])
    return names


def referenced_modules(tree: ast.AST) -> set[str]:
    """Names used as the base of an attribute access, e.g. shlex in shlex.quote."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            found.add(node.value.id)
    return found


def missing_imports(source: str) -> list[str]:
    """Allowlisted modules the source uses but does not import."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    missing = (referenced_modules(tree) & ALLOWED_IMPORTS) - imported_names(tree)
    return sorted(missing)


def _insertion_point(tree: ast.Module) -> tuple[int, bool]:
    """Where to insert, and whether it adjoins an existing import block.

    Insertion goes immediately after the last import so the new line joins
    that block, rather than after the blank line below it, which would leave
    the import orphaned from the group it belongs to.
    """
    position = 0
    after_import = False
    for node in tree.body:
        is_docstring = (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        )
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            position = node.end_lineno or node.lineno
            after_import = True
            continue
        if is_docstring:
            position = node.end_lineno or node.lineno
            after_import = False
            continue
        break
    return position, after_import


def insert_imports(source: str, modules: list[str]) -> str:
    """Return *source* with `import <module>` added for each of *modules*."""
    if not modules:
        return source
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return source

    lines = source.splitlines(keepends=True)
    at, after_import = _insertion_point(tree)

    newline = "\r\n" if lines and lines[0].endswith("\r\n") else "\n"
    block = [f"import {m}{newline}" for m in modules]

    # A docstring should keep its blank line before the imports start.
    if at > 0 and not after_import:
        block.insert(0, newline)

    # And the block needs separating from whatever follows it.
    if at < len(lines) and lines[at].strip():
        block.append(newline)

    return "".join(lines[:at] + block + lines[at:])


def complete_imports(source: str) -> tuple[str, list[str]]:
    """Add any allowlisted imports the source is missing.

    Returns the updated source and the modules that were added.
    """
    needed = missing_imports(source)
    if not needed:
        return source, []
    return insert_imports(source, needed), needed
