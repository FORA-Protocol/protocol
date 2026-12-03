"""Structural guard: the Python SDK's library code reads no environment variable.

The rule and its reason are AGENTS.md's, under "SDK code": the SDK's library code names no
environment reader. The Go and TypeScript SDKs hold it with their own parsers
(``sdk/go/internal/envguard`` and ``sdk/ts/tests/no-environment-reads.guard.test.ts``).
Every source file under the SDK's root is read except a path the exemption table names with
its reason, and an exemption that matches no file fails the guard.

In Python the SDK's root is the package directory ``fora_sdk`` (the suite lives outside
it), the files are read with :mod:`ast`, and the set (``_READERS``) is the members of
``os``, ``os.path`` and ``tempfile`` that read or write the environment, including the
ones that read HOME or TMPDIR. A name counts as an identifier, an attribute, a name in an
import, a definition's name, a parameter or a keyword argument.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from harness.corpus import scan

_ROOT = Path(__file__).resolve().parents[1] / "fora_sdk"
_READERS = frozenset(
    {
        "environ",
        "environb",
        "getenv",
        "getenvb",
        "putenv",
        "unsetenv",
        "expandvars",
        "expanduser",
        "gettempdir",
        "gettempdirb",
    }
)

#: The guard's config: each path under the SDK's root it does not read, as a regular
#: expression over the slash-separated relative path, and the reason. Nothing in the
#: package is exempt.
EXEMPTIONS: dict[str, str] = {}


def _names(node: ast.AST) -> list[str]:
    """The names ``node`` writes in code, by the forms the rule counts."""
    match node:
        case ast.Name(id=name) | ast.Attribute(attr=name) | ast.arg(arg=name):
            return [name]
        case ast.alias(name=name, asname=asname):
            return [*name.split("."), *([asname] if asname else [])]
        case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name):
            return [name]
        case ast.keyword(arg=str(name)):
            return [name]
        case ast.Constant(value=str(value)):
            return [value]
    return []


def environment_readers(source: str) -> list[str]:
    """Each environment reader ``source`` names, as ``line:column name``."""
    found: list[tuple[int, int, str]] = []
    for node in ast.walk(ast.parse(source)):
        hits = [name for name in _names(node) if name in _READERS]
        found += [(getattr(node, "lineno", 0), getattr(node, "col_offset", 0), h) for h in hits]
    return [f"{line}:{col} {name}" for line, col, name in sorted(found)]


def test_no_library_module_reads_the_environment() -> None:
    offenders, unused = scan(_ROOT, EXEMPTIONS, environment_readers)
    assert offenders == {}, "pass the value in through the API instead"
    assert unused == set(), "an exemption matches no file; remove it"


@pytest.mark.parametrize(
    ("source", "found"),
    [
        ("import os\nX = os.environ['X']\n", ["2:4 environ"]),
        (
            "import os\nX = os.getenv('X'), os.getenvb(b'X'), os.environb\n",
            ["2:4 getenv", "2:20 getenvb", "2:38 environb"],
        ),
        ("import os\nos.putenv('X', ''); os.unsetenv('X')\n", ["2:0 putenv", "2:20 unsetenv"]),
        (
            "import os\nX = os.path.expandvars('$X'), os.path.expanduser('~')\n",
            ["2:4 expandvars", "2:30 expanduser"],
        ),
        (
            "import tempfile\nX = tempfile.gettempdir(), tempfile.gettempdirb()\n",
            ["2:4 gettempdir", "2:27 gettempdirb"],
        ),
        ("import os as o\nX = o.environ\n", ["2:4 environ"]),
        ("import posix\nX = posix.environ\n", ["2:4 environ"]),
        ("from os import environ\n", ["1:15 environ"]),
        ("from os import path, getenv as g\n", ["1:21 getenv"]),
        ("from os import (\n    environ,\n)\n", ["2:4 environ"]),
        ("from os import *\nX = environ\n", ["2:4 environ"]),
        ("import os\nX = getattr(os, 'environ')\n", ["2:16 environ"]),
        ("import os\nX = os.__dict__['environ']\n", ["2:16 environ"]),
        ("import importlib\nX = importlib.import_module('os').environ\n", ["2:4 environ"]),
        ("X = __import__('os').getenv('X')\n", ["1:4 getenv"]),
        ("import os\nread = os.getenv\n", ["2:7 getenv"]),
        ("def getenv():\n    return 1\n", ["1:0 getenv"]),
        ("def f(environ):\n    return environ\n", ["1:6 environ", "2:11 environ"]),
        ("f(environ=1)\n", ["1:2 environ"]),
        ("X = f'environ'\n", ["1:6 environ"]),
        ("import os\nX = 'a // b # c'; Y = os.environ\n", ["2:22 environ"]),
    ],
)
def test_the_guard_catches_every_form(source: str, found: list[str]) -> None:
    assert environment_readers(source) == found


@pytest.mark.parametrize(
    "source",
    [
        "# os.environ is not read\nimport os\n",
        "import os\nX = 'os.environ and os.getenv'\n",
        "import os\nos.environment_name = 1\n",
        "import os\nX = getattr(os, 'env' + 'iron')\n",
    ],
)
def test_a_mention_or_an_assembled_name_is_not_caught(source: str) -> None:
    assert environment_readers(source) == []
