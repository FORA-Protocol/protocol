"""Paths in the repository and the Python SDK's tree, and the walk the SDK's structural
guards share."""

from __future__ import annotations

import pathlib
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

# sdk/python/tests/harness/paths.py -> repo root is parents[4]
# (harness -> tests -> python -> sdk -> <repo root>).
REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
#: The Python SDK's package directory, the root of its library code.
PY_SDK = REPO_ROOT / "sdk" / "python" / "fora_sdk"
#: The Python SDK's test suite.
PY_TESTS = REPO_ROOT / "sdk" / "python" / "tests"
TS_SDK = REPO_ROOT / "sdk" / "ts"
TS_PACKAGE = TS_SDK / "package.json"
SYMBOL_MAP = REPO_ROOT / "sdk" / "parity" / "symbol-map.json"
PARITY_MATRIX = REPO_ROOT / "docs" / "sdk-parity-matrix.md"


def _exempt(exemptions: Mapping[str, str], path: str) -> str | None:
    """The pattern of ``exemptions`` that covers ``path``, or None. Each key is a regular
    expression over the slash-separated path relative to a structural guard's root."""
    return next((p for p in exemptions if re.search(p, path)), None)


def scan(
    root: pathlib.Path, exemptions: Mapping[str, str], findings: Callable[[str], list[str]]
) -> tuple[dict[str, list[str]], set[str]]:
    """The walk the structural guards share (``test_guards_no_environment_reads.py``,
    ``test_guards_no_sdk_patching.py``), so both apply one exemption rule: the findings of
    each ``.py`` file under ``root`` that no exemption covers, keyed by its relative path,
    and the patterns of the exemptions that covered no file. ``findings`` maps a file's
    source to what the guard finds in it."""
    sources = sorted(root.rglob("*.py"))
    assert sources, f"no source file under {root}; the guard would check nothing"
    used: set[str] = set()
    offenders: dict[str, list[str]] = {}
    for path in sources:
        relative = path.relative_to(root).as_posix()
        if (pattern := _exempt(exemptions, relative)) is not None:
            used.add(pattern)
        elif found := findings(path.read_text(encoding="utf-8")):
            offenders[relative] = found
    return offenders, set(exemptions) - used
