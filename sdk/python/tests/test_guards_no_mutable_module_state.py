"""Structural guard: the SDK's library code holds no module-level mutable container.

A table at module level that a caller or a test can reach (``fora_sdk.x._TABLE``) is state
they could change to relax a check: a ``dict``, ``list`` or ``set`` is edited in place, which
the patch guard (``test_guards_no_sdk_patching.py``) does not see. A table is therefore a
``tuple``, a ``frozenset`` or a ``MappingProxyType``. ``__all__`` is exempt: it names exports
and decides no check. Every ``.py`` file of ``fora_sdk`` is read with :mod:`ast`, and nothing
is exempt.
"""

from __future__ import annotations

import ast

import pytest
from harness.paths import PY_SDK, scan

#: The guard's config: each path under ``fora_sdk`` it does not read, as a regular expression
#: over the slash-separated relative path, and the reason. Nothing is exempt.
EXEMPTIONS: dict[str, str] = {}

_MUTABLE_LITERALS = (ast.Dict, ast.List, ast.Set, ast.DictComp, ast.ListComp, ast.SetComp)
_MUTABLE_CALLS = frozenset({"dict", "list", "set", "bytearray", "defaultdict", "OrderedDict"})


def _target_name(node: ast.stmt) -> str | None:
    match node:
        case ast.Assign(targets=[ast.Name(id=name)]) | ast.AnnAssign(target=ast.Name(id=name)):
            return name
    return None


def _is_mutable(value: ast.expr | None) -> bool:
    if isinstance(value, _MUTABLE_LITERALS):
        return True
    return (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Name)
        and value.func.id in _MUTABLE_CALLS
    )


def mutable_tables(source: str) -> list[str]:
    """Each module-level name ``source`` binds to a mutable container, as ``line name``."""
    found: list[str] = []
    for node in ast.parse(source).body:
        name = _target_name(node)
        value = node.value if isinstance(node, ast.Assign | ast.AnnAssign) else None
        if name is not None and name != "__all__" and _is_mutable(value):
            found.append(f"{node.lineno} {name}")
    return found


def test_the_sdk_holds_no_module_level_mutable_container() -> None:
    offenders, unused = scan(PY_SDK, EXEMPTIONS, mutable_tables)
    assert offenders == {}
    assert unused == set()


@pytest.mark.parametrize(
    ("source", "found"),
    [
        ("_T = {'a': 1}\n", ["1 _T"]),
        ("_T: dict[str, int] = {}\n", ["1 _T"]),
        ("_T = [1]\n", ["1 _T"]),
        ("_T = set()\n", ["1 _T"]),
        ("_T = dict(a=1)\n", ["1 _T"]),
        ("_T = {x for x in y}\n", ["1 _T"]),
        ("_T = (1, 2)\n_U = frozenset({1})\n_V = MappingProxyType({'a': 1})\n", []),
        ("__all__ = ['a']\n", []),
        ("def f():\n    t = {}\n", []),
    ],
)
def test_the_guard_finds_a_mutable_table(source: str, found: list[str]) -> None:
    assert mutable_tables(source) == found
