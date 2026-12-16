"""The finding model every tool's reader builds, and the helpers the readers share.

A Reported is one finding as its tool printed it. A Finding is what the baseline holds: a
finding's identity, with the size it was measured at kept apart (Size, `measure`). A Format
says how to read one tool: its parser, which exit codes mean it ran or found something, and
which values in its messages measure a size. This module imports no reader: the readers
are in golangci_formats.py, python_formats.py, ts_formats.py and scan_formats.py, and formats.py
is the registry that holds them all by the name a gate passes as --format. The API gates'
readers are in api_formats.py. It needs only the Python standard library.
"""

from __future__ import annotations

import contextlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from scope import REPO_ROOT

if TYPE_CHECKING:
    from collections.abc import Callable


@dataclass(frozen=True)
class Reported:
    """One finding as its tool reported it.

    `line` is the 1-based line the finding points at, or None for a finding about
    a whole file. `size` is a size the tool states apart from its message (only
    the `lines` format has one); every other size is measured from the message.
    `symbol` is set by an API gate's reader (api_formats.py) for a change of a
    symbol, and `values` for a constant whose value changed, before and after;
    api_rules.kept() reads both. They are None for every other finding.
    """

    path: str
    rule: str
    message: str
    line: int | None = None
    size: int | None = None
    symbol: str | None = None
    values: tuple[str, str] | None = None


@dataclass(frozen=True, order=True)
class Finding:
    """A finding's identity in the baseline: never its line number.

    `source` is the text of the line the finding points at, stripped, or "" for a
    finding with no line. A finding that moves within its file keeps its identity,
    unless its message changes with it, as a clone's hash can (`parse_jscpd`); one
    whose line moves to another file has a new one, and carry.py carries its
    baseline entry there when git reports that file as a rename or a copy of the
    first. Two findings of one rule in one file, with the same message, are told
    apart by their lines.
    """

    path: str
    rule: str
    message: str
    source: str = ""


@dataclass(frozen=True)
class Size:
    """A measured value in a tool's message, which the baseline keeps apart from it.

    `pattern` names the value `size`. Most sizes are worse when larger: a
    function's length, an argument count, a complexity. A maintainability index
    is worse when smaller, and `lower_is_worse` says so.
    """

    pattern: re.Pattern[str]
    lower_is_worse: bool = False


@dataclass(frozen=True)
class Format:
    """How to read one tool's output, and how to tell a run that worked from one that did not.

    `ran` lists the exit codes of a run that worked; any other code is a failed
    run. `found` lists the codes among them that the tool uses to say it reported
    something, so a run that exits with one and holds no finding failed (a crash
    that exits 1, for one). `keep` drops the findings another gate reports, those
    that are not about this repository's code, and, for an API gate, a change its
    rule allows (api_rules.kept). `sizes` are the measured values
    the tool's messages carry, and `unstable` the values that change with
    unrelated edits and measure nothing the gate can hold; both are replaced by
    `N` in the message. `line_refs` replaces the number in a reference to another
    line ("defined on line 12"), which moves with every edit above it. How a
    finding's entry follows its code to another file is carry.py's, not the
    reader's.
    """

    parse: Callable[[str], list[Reported]]
    ran: frozenset[int]
    found: frozenset[int] = frozenset()
    keep: Callable[[Reported], bool] = lambda _: True
    sizes: tuple[Size, ...] = ()
    unstable: tuple[re.Pattern[str], ...] = ()
    line_refs: bool = True


def relpath(path: str) -> str:
    """Return `path` relative to the repository root, with forward slashes."""
    p = Path(path)
    if p.is_absolute():
        # A path outside the repository stays absolute, so the finding still names it.
        with contextlib.suppress(ValueError):
            p = p.resolve().relative_to(REPO_ROOT)
    return p.as_posix().removeprefix("./")


def line_number(value: object) -> int | None:
    """Return `value` as a 1-based line number, or None when the tool gave no line."""
    return value if isinstance(value, int) and value >= 1 else None


def load_json(out: str, tool: str) -> object:
    """Parse `out` as JSON, or refuse it as output that `tool` did not write."""
    try:
        return json.loads(out)
    except json.JSONDecodeError as exc:
        raise ValueError(f"not {tool} JSON output ({exc}): {out[:200]!r}") from exc


# A message that names another line ("already defined on line 12") would move with
# every edit above that line, so the number is replaced by `N`.
LINE_REF = re.compile(r"\bline \d+\b")


def measure(fmt: Format, message: str) -> tuple[str, int | None, bool]:
    """Return `message` with its line references and sizes replaced by `N`, its size,
    and whether that size is worse when lower.

    A message with more than one measured value keeps the worst as its size.
    """
    if fmt.line_refs:
        message = LINE_REF.sub("line N", message)
    found: list[tuple[int, bool]] = []
    for size in fmt.sizes:
        found += [(int(m["size"]), size.lower_is_worse) for m in size.pattern.finditer(message)]
        message = size.pattern.sub(_n_for("size"), message)
    for pattern in fmt.unstable:
        message = pattern.sub(_n_for("drop"), message)
    if not found:
        return message, None, False
    value, lower = max(found, key=lambda s: -s[0] if s[1] else s[0])
    return message, value, lower


def _n_for(group: str) -> Callable[[re.Match[str]], str]:
    """Return a re.sub replacement that writes `N` for `group` and keeps the rest."""

    def replace(m: re.Match[str]) -> str:
        text, start = m[0], m.start(group) - m.start()
        return text[:start] + "N" + text[start + len(m[group]) :]

    return replace


def size_pattern(pattern: str, *, lower_is_worse: bool = False) -> Size:
    return Size(re.compile(pattern), lower_is_worse)


# `(N > M)`: the measured value and the limit it exceeded, as ruff and funlen write them.
OVER_LIMIT = size_pattern(r"\((?P<size>\d+) > \d+\)")
