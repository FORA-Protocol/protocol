"""No module of the test tree imports a test module: shared test code lives in the harness.

A test module is a module under ``sdk/python/tests`` whose name starts with ``test_``; the
harness is every other module there. A helper that one test module imports from another
sits where nobody looks for shared code, and the next author copies it instead. So every
module is parsed, and an ``import test_x`` or ``from test_x import ...`` statement, at any
depth, fails the run with the importer and the module it imports. Those are the two forms
the tree writes an import in; a module loaded by a computed name is not looked for.
"""

from __future__ import annotations

import ast
from pathlib import Path

_TESTS = Path(__file__).resolve().parent


def _imported_modules(tree: ast.AST) -> list[str]:
    """The top-level name of every module ``tree`` imports, at any depth."""
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.extend(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.append(node.module.split(".")[0])
    return names


def test_no_module_of_the_test_tree_imports_a_test_module() -> None:
    modules = sorted(p for p in _TESTS.rglob("*.py") if "__pycache__" not in p.parts)
    assert _TESTS / "test_client.py" in modules, "the test tree was not found"

    crossings = [
        f"{path.relative_to(_TESTS)} imports {name}"
        for path in modules
        for name in _imported_modules(ast.parse(path.read_text(encoding="utf-8")))
        if name.startswith("test_")
    ]

    assert crossings == [], (
        "a module imports a test module; move what it imports into a harness module (a "
        "module under sdk/python/tests whose name does not start with test_): "
        + "; ".join(crossings)
    )


def test_no_test_module_patches_the_environment() -> None:
    modules = sorted(_TESTS.glob("test_*.py"))
    assert _TESTS / "test_client.py" in modules, "the test tree was not found"

    patches = [
        f"{path.name}:{node.lineno}"
        for path in modules
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("setenv", "delenv")
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "monkeypatch"
    ]

    assert patches == [], "a test sets the environment; the harness does: " + "; ".join(patches)


def _names_the_resolver(node: ast.expr) -> bool:
    """Whether a patching call's argument names the platform resolver."""
    if isinstance(node, ast.Name):
        return node.id == "socket"
    return isinstance(node, ast.Constant) and (
        str(node.value).startswith("socket.") or "getaddrinfo" in str(node.value)
    )


def test_no_test_module_patches_the_resolver() -> None:
    modules = sorted(p for p in _TESTS.rglob("*.py") if "__pycache__" not in p.parts)
    assert _TESTS / "harness" / "dns.py" in modules, "the test tree was not found"

    patches = [
        f"{path.relative_to(_TESTS)}:{node.lineno}"
        for path in modules
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in ("setattr", "delattr")
        and any(map(_names_the_resolver, node.args[:2]))
    ]

    assert patches == [], "a test patches the resolver; take a name of `dns_name`: " + "; ".join(
        patches
    )
