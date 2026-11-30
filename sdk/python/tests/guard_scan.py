"""The walk the Python SDK's structural guards share.

A guard (``test_guards_no_environment_reads.py``, ``test_guards_no_sdk_patching.py``) reads
every ``.py`` file under its root except a path its exemption table names with a reason,
and fails on an exemption that matches no file. ``scan`` does the walk and keeps that
count, so both guards apply one exemption rule.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def exempt(exemptions: dict[str, str], path: str) -> str | None:
    """The pattern of ``exemptions`` that covers ``path``, or None. Each key is a regular
    expression over the slash-separated path relative to the guard's root."""
    return next((p for p in exemptions if re.search(p, path)), None)


def scan(
    root: Path, exemptions: dict[str, str], findings: Callable[[str], list[str]]
) -> tuple[dict[str, list[str]], set[str]]:
    """The findings of each ``.py`` file under ``root`` that no exemption covers, keyed by
    its relative path, and the patterns of the exemptions that covered no file.
    ``findings`` maps a file's source to what the guard finds in it."""
    sources = sorted(root.rglob("*.py"))
    assert sources, f"no source file under {root}; the guard would check nothing"
    used: set[str] = set()
    offenders: dict[str, list[str]] = {}
    for path in sources:
        relative = path.relative_to(root).as_posix()
        if (pattern := exempt(exemptions, relative)) is not None:
            used.add(pattern)
        elif found := findings(path.read_text(encoding="utf-8")):
            offenders[relative] = found
    return offenders, set(exemptions) - used
