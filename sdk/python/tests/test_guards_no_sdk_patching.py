"""Structural guard: no test of the Python SDK overwrites the SDK's module-level state.

The rule and its reason are AGENTS.md's, under "SDK code": no test overwrites the SDK's
own module-level state. The Go and TypeScript SDKs hold it with their own parsers
(``sdk/go/internal/patchguard`` and ``sdk/ts/tests/no-sdk-patching.guard.test.ts``). Every
test file is read except a path the exemption table names with its reason, and an
exemption that matches no file fails the guard.

In Python the test files are every ``.py`` file of ``sdk/python/tests``, the harness
modules included, read with :mod:`ast`. A target is the SDK's when its base is a name an
``import`` of ``fora_sdk`` (or of a module under it) binds anywhere in the file, a name an
assignment (``=``, an annotated assignment or ``:=``) binds to such a value anywhere in the
file (``s = _ssrf``), an attribute or subscript of such a target, ``getattr(...)`` or
``vars(...)`` of one, or a call or subscript with a string argument that names ``fora_sdk``
or a module under it (``importlib.import_module("fora_sdk.x")``,
``sys.modules["fora_sdk.x"]``). A finding is
an assignment, an augmented or annotated assignment, or a ``del`` whose target is an
attribute or an element of such a base; and a call of a function or method named
``setattr``, ``delattr``, ``setitem``, ``delitem`` or ``patch``, or of ``patch``'s
``object``, ``dict`` or ``multiple`` form, whose first argument is such a base or a string
that names ``fora_sdk``: the builtins, ``monkeypatch``'s methods and
:mod:`unittest.mock`'s ``patch`` are among them. Binding a
name the file imported from the SDK to something else changes only the file's own name,
and is not a finding. A mutation through a method (``.update``, ``.append``), a name
assembled at run time, and a module that reaches a name some other way (a loop variable, a
function's parameter, a destructured tuple) are not caught.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from harness.paths import PY_SDK, PY_TESTS, scan

_GUARDED_BACKENDS = PY_SDK / "resolvers" / "_http.py"
_SDK = "fora_sdk"

#: The guard's config: each path under ``sdk/python/tests`` it does not read, as a regular
#: expression over the slash-separated relative path, and the reason. Nothing is exempt.
EXEMPTIONS: dict[str, str] = {}

_SETTERS = frozenset({"setattr", "delattr", "setitem", "delitem"})
_PATCH_FORMS = frozenset({"object", "dict", "multiple"})


def _names_sdk(value: object) -> bool:
    """Whether ``value`` is a string that names the SDK package or a module under it."""
    return isinstance(value, str) and (value == _SDK or value.startswith(f"{_SDK}."))


def _sdk_imports(tree: ast.AST) -> set[str]:
    """The names an import of the SDK binds anywhere in ``tree``."""
    bound: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            bound |= {
                alias.asname or alias.name.split(".")[0]
                for alias in node.names
                if _names_sdk(alias.name)
            }
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and _names_sdk(node.module):
            bound |= {alias.asname or alias.name for alias in node.names if alias.name != "*"}
    return bound


def _name_bindings(tree: ast.AST) -> list[tuple[str, ast.expr]]:
    """Each plain name an assignment, an annotated assignment or ``:=`` binds in ``tree``,
    with the value it binds."""
    pairs: list[tuple[str, ast.expr]] = []
    for node in ast.walk(tree):
        match node:
            case ast.Assign(targets=targets, value=value):
                pairs += [(t.id, value) for t in targets if isinstance(t, ast.Name)]
            case ast.AnnAssign(target=ast.Name(id=name), value=ast.expr() as value):
                pairs.append((name, value))
            case ast.NamedExpr(target=ast.Name(id=name), value=value):
                pairs.append((name, value))
    return pairs


class _Finder:
    """The findings of one parsed file, by the forms the rule counts."""

    def __init__(self, tree: ast.AST) -> None:
        self._bound = _sdk_imports(tree)
        self._follow_aliases(_name_bindings(tree))
        self.found: list[tuple[int, int, str]] = []
        for node in ast.walk(tree):
            self._visit(node)

    def _follow_aliases(self, pairs: list[tuple[str, ast.expr]]) -> None:
        """Adds each name bound to a value reached from the SDK, until no name is added,
        so an alias of an alias is followed whatever order the file binds them in. A string
        value is not followed: a name that holds ``"fora_sdk.x"`` is not the module."""
        added = True
        while added:
            new = {
                name
                for name, value in pairs
                if name not in self._bound
                and not isinstance(value, ast.Constant)
                and self._reaches_sdk(value)
            }
            self._bound |= new
            added = bool(new)

    def _reaches_sdk(self, node: ast.expr) -> bool:
        """Whether ``node`` is, or is reached from, the SDK's module-level state."""
        match node:
            case ast.Name(id=name):
                reached = name in self._bound
            case ast.Constant(value=value):
                reached = _names_sdk(value)
            case ast.Attribute(value=base):
                reached = self._reaches_sdk(base)
            case ast.Subscript(value=base, slice=key):
                reached = self._reaches_sdk(base) or _names_sdk(getattr(key, "value", None))
            case ast.Call(func=ast.Name(id="getattr" | "vars"), args=[base, *_]):
                reached = self._reaches_sdk(base)
            case ast.Call(args=args):
                reached = any(_names_sdk(getattr(arg, "value", None)) for arg in args)
            case _:
                reached = False
        return reached

    def _overwrites(self, target: ast.expr) -> bool:
        """Whether assigning to (or deleting) ``target`` overwrites the SDK's state."""
        match target:
            case ast.Attribute(value=base) | ast.Subscript(value=base):
                return self._reaches_sdk(base)
            case ast.Tuple(elts=parts) | ast.List(elts=parts):
                return any(self._overwrites(part) for part in parts)
            case ast.Starred(value=inner):
                return self._overwrites(inner)
        return False

    def _patches(self, call: ast.Call) -> bool:
        """Whether ``call`` sets, deletes or patches the SDK's state."""
        match call.func:
            case ast.Name(id=name) | ast.Attribute(attr=name) if name in _SETTERS | {"patch"}:
                pass
            case ast.Attribute(attr=form, value=ast.Name(id="patch") | ast.Attribute(attr="patch")):
                if form not in _PATCH_FORMS:
                    return False
            case _:
                return False
        return bool(call.args) and self._reaches_sdk(call.args[0])

    def _visit(self, node: ast.AST) -> None:
        match node:
            case ast.Assign(targets=targets) | ast.Delete(targets=targets):
                hits = [t for t in targets if self._overwrites(t)]
            case ast.AugAssign(target=target) | ast.AnnAssign(target=target, value=ast.expr()):
                hits = [target] if self._overwrites(target) else []
            case ast.Call() if self._patches(node):
                hits = [node]
            case _:
                hits = []
        self.found += [(hit.lineno, hit.col_offset, ast.unparse(hit)) for hit in hits]


def sdk_patches(source: str) -> list[str]:
    """Each place ``source`` overwrites the SDK's state, as ``line:column code``."""
    found = _Finder(ast.parse(source)).found
    return [f"{line}:{col} {code}" for line, col, code in sorted(found)]


def test_no_test_overwrites_the_sdks_state() -> None:
    assert PY_TESTS in Path(__file__).resolve().parents, "the guard must scan the suite it is in"
    offenders, unused = scan(PY_TESTS, EXEMPTIONS, sdk_patches)
    assert offenders == {}, "pass what the test needs through the public API instead"
    assert unused == set(), "an exemption matches no file; remove it"


_IMPORT = "from fora_sdk.resolvers import _fetch, _ssrf\n"


@pytest.mark.parametrize(
    ("source", "found"),
    [
        (_IMPORT + "_ssrf.blocked_address = lambda a: False\n", ["2:0 _ssrf.blocked_address"]),
        (
            _IMPORT + "_fetch._TOTAL_FETCH_DEADLINE_S *= 0.01\n",
            ["2:0 _fetch._TOTAL_FETCH_DEADLINE_S"],
        ),
        (
            _IMPORT + "_fetch._TOTAL_FETCH_DEADLINE_S: float = 0.3\n",
            ["2:0 _fetch._TOTAL_FETCH_DEADLINE_S"],
        ),
        (_IMPORT + "del _ssrf.blocked_address\n", ["2:4 _ssrf.blocked_address"]),
        (
            _IMPORT + "_ssrf.TABLE['k'] = 1; _ssrf.__dict__['blocked_address'] = 1\n",
            ["2:0 _ssrf.TABLE['k']", "2:22 _ssrf.__dict__['blocked_address']"],
        ),
        (_IMPORT + "_ssrf.x, y = 1, 2\n", ["2:0 (_ssrf.x, y)"]),
        (
            "import fora_sdk.resolvers._ssrf\nfora_sdk.resolvers._ssrf.blocked_address = 1\n",
            ["2:0 fora_sdk.resolvers._ssrf.blocked_address"],
        ),
        (
            "import fora_sdk.resolvers._ssrf as s\ns.blocked_address = 1\n",
            ["2:0 s.blocked_address"],
        ),
        ("from fora_sdk.client import Client\nClient.timeout = 1\n", ["2:0 Client.timeout"]),
        ("def f():\n    from fora_sdk.resolvers import _ssrf\n    _ssrf.x = 1\n", ["3:4 _ssrf.x"]),
        (
            _IMPORT + "def t(monkeypatch):\n    monkeypatch.setattr(_ssrf, 'x', 1)\n",
            ["3:4 monkeypatch.setattr(_ssrf, 'x', 1)"],
        ),
        (
            "def t(monkeypatch):\n    monkeypatch.setattr('fora_sdk.resolvers._ssrf.x', 1)\n",
            ["2:4 monkeypatch.setattr('fora_sdk.resolvers._ssrf.x', 1)"],
        ),
        (
            _IMPORT + "def t(monkeypatch):\n    monkeypatch.delattr(_ssrf, 'blocked_address')\n",
            ["3:4 monkeypatch.delattr(_ssrf, 'blocked_address')"],
        ),
        (
            _IMPORT + "def t(monkeypatch):\n    monkeypatch.setitem(_ssrf.TABLE, 'k', 1)\n",
            ["3:4 monkeypatch.setitem(_ssrf.TABLE, 'k', 1)"],
        ),
        (
            _IMPORT + "setattr(_ssrf, 'blocked_address', 1); delattr(_fetch, 'x')\n",
            ["2:0 setattr(_ssrf, 'blocked_address', 1)", "2:38 delattr(_fetch, 'x')"],
        ),
        (
            _IMPORT + "setattr(getattr(_ssrf, 'inner'), 'x', 1)\n",
            ["2:0 setattr(getattr(_ssrf, 'inner'), 'x', 1)"],
        ),
        (_IMPORT + "vars(_ssrf)['blocked_address'] = 1\n", ["2:0 vars(_ssrf)['blocked_address']"]),
        (
            "import importlib\nimportlib.import_module('fora_sdk.resolvers._ssrf').x = 1\n",
            ["2:0 importlib.import_module('fora_sdk.resolvers._ssrf').x"],
        ),
        (
            "import sys\nsys.modules['fora_sdk.resolvers._ssrf'].x = 1\n",
            ["2:0 sys.modules['fora_sdk.resolvers._ssrf'].x"],
        ),
        (
            "from unittest import mock\nmock.patch('fora_sdk.resolvers._ssrf.x', 1)\n",
            ["2:0 mock.patch('fora_sdk.resolvers._ssrf.x', 1)"],
        ),
        (
            "from unittest.mock import patch\n@patch('fora_sdk._ssrf.x')\ndef t(): ...\n",
            ["2:1 patch('fora_sdk._ssrf.x')"],
        ),
        (
            _IMPORT + "from unittest import mock\nmock.patch.object(_ssrf, 'x', 1)\n",
            ["3:0 mock.patch.object(_ssrf, 'x', 1)"],
        ),
        (
            _IMPORT + "from unittest.mock import patch\npatch.dict(_ssrf.TABLE, k=1)\n",
            ["3:0 patch.dict(_ssrf.TABLE, k=1)"],
        ),
        (
            _IMPORT + "from unittest.mock import patch\npatch.multiple(_ssrf, x=1)\n",
            ["3:0 patch.multiple(_ssrf, x=1)"],
        ),
        (
            _IMPORT + "def t(monkeypatch):\n    s = _ssrf\n    monkeypatch.setattr(s, 'x', 1)\n",
            ["4:4 monkeypatch.setattr(s, 'x', 1)"],
        ),
        (_IMPORT + "s: object = _ssrf\ns.blocked_address = 1\n", ["3:0 s.blocked_address"]),
        (_IMPORT + "if (s := _ssrf):\n    del s.blocked_address\n", ["3:8 s.blocked_address"]),
        (_IMPORT + "def f():\n    t.x = 1\nt = s = _ssrf.inner\n", ["3:4 t.x"]),
        (_IMPORT + "def f():\n    u.x = 1\nu = t\nt = _ssrf\n", ["3:4 u.x"]),
        (
            "import importlib\nm = importlib.import_module('fora_sdk.resolvers._ssrf')\nm.x = 1\n",
            ["3:0 m.x"],
        ),
    ],
)
def test_the_guard_catches_every_form(source: str, found: list[str]) -> None:
    assert sdk_patches(source) == found


@pytest.mark.parametrize(
    "source",
    [
        "# _ssrf.blocked_address = None is named here and not run\n",
        _IMPORT + "x = _ssrf.blocked_address; y = 'fora_sdk.resolvers._ssrf.x'\n",
        "from fora_sdk.resolvers import blocked_address\nblocked_address = None\n",
        "from fora_sdk.client import Client\nclient = Client()\nclient.timeout = 1\n",
        "import socket\ndef t(monkeypatch):\n    monkeypatch.setattr(socket, 'getaddrinfo', 1)\n",
        "def t(mp):\n    mp.setenv('X', '1'); mp.setattr('socket.x', 1)\n",
        "from . import fora_sdk\nfora_sdk.x = 1\n",
        _IMPORT + "_ssrf.TABLE.update(k=1)\n",
        "import importlib\nimportlib.import_module('fora' + '_sdk').x = 1\n",
        "s = 'fora_sdk.resolvers._ssrf'\ns.x = 1\n",
        _IMPORT + "s = _ssrf.blocked_address('10.0.0.1')\ns.x = 1\n",
    ],
)
def test_what_the_guard_must_not_count_is_not_caught(source: str) -> None:
    assert sdk_patches(source) == []


#: The checks the guarded transports run on every request and dial: the address classifier
#: and the scheme decision, each bound in an ``__init__``.
_BOUND_CHECKS = frozenset({"blocked_address", "https_allowed"})

#: A function that looks the scheme decision up by name on each call, so binding it binds
#: nothing: the guarded transports never name it.
_LOOKS_UP_PER_CALL = frozenset({"require_https"})


def check_lookups(source: str) -> list[str]:
    """Each place ``source`` names a check of :data:`_BOUND_CHECKS` outside an ``__init__``,
    or a function of :data:`_LOOKS_UP_PER_CALL` anywhere, as ``line:column name``."""
    found: list[str] = []

    def visit(node: ast.AST, in_init: bool) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            in_init = node.name == "__init__"
        match node:
            case ast.Name(id=name) | ast.Attribute(attr=name) if (
                name in _BOUND_CHECKS and not in_init
            ) or name in _LOOKS_UP_PER_CALL:
                found.append(f"{node.lineno}:{node.col_offset} {name}")
        for child in ast.iter_child_nodes(node):
            visit(child, in_init)

    visit(ast.parse(source), in_init=False)
    return found


def test_the_guarded_transports_bind_their_checks_when_built() -> None:
    """The guarded backends and the scheme-guard transports look the classifier and the
    scheme decision up once, when they are built, never by name per request or dial, so
    rebinding the module's ``blocked_address`` or ``https_allowed`` later does not reach a
    client already made. They never name ``require_https``, which looks the decision up
    on each call. The classifier still reads the module's prefix table on each
    call; the patch guard above is what refuses a test that would rebind that, or either
    function. Since no test may rebind them, none can observe the binding by doing so; this
    reads the source instead."""
    assert check_lookups(_GUARDED_BACKENDS.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(
    ("source", "found"),
    [
        (
            "class B:\n    def connect_tcp(self):\n        return _ssrf.blocked_address(a)\n",
            ["3:15 blocked_address"],
        ),
        (
            "class B:\n    async def connect_tcp(self):\n        return blocked_address(a)\n",
            ["3:15 blocked_address"],
        ),
        (
            "class T:\n    def handle_request(self, r):\n        _ssrf.https_allowed(r)\n",
            ["3:8 https_allowed"],
        ),
        (
            "CHECK = _ssrf.blocked_address\nSCHEME = https_allowed\n",
            ["1:8 blocked_address", "2:9 https_allowed"],
        ),
        ("class B:\n    def __init__(self):\n        self._blocked = _ssrf.blocked_address\n", []),
        (
            "class T:\n    def __init__(self):\n        self._check = _ssrf.https_allowed\n",
            [],
        ),
        (
            "class T:\n    def __init__(self):\n        self._check = _ssrf.require_https\n",
            ["3:22 require_https"],
        ),
        ("# _ssrf.blocked_address(a) is named here\nX = 'https_allowed'\n", []),
    ],
)
def test_the_check_lookup_scan_catches_a_lookup_outside_init(source: str, found: list[str]) -> None:
    assert check_lookups(source) == found
