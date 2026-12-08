"""The readers of the SDK API gates' output, one Format per gate, as formats.py has for the rest.

An API gate's command is scripts/gates/api_diff.py, which prints what the SDK's tool
reports. Each finding is one incompatible change, or, for Go, a module path that does
not fit the release's major. A finding has no line: it is about a symbol or a report,
and an edit elsewhere in a file must not change it. A reader sets the finding's
symbol, and each Format's `keep` is api_rules.kept for its SDK, which drops what the
gate allows; the readers decide nothing. ratchet.py reads API_FORMATS by the name a gate passes as
--format.

The module needs only the Python standard library.
"""

from __future__ import annotations

import json
import re
from functools import partial

from api_rules import kept
from format_model import Format, Reported, load_json


def parse_goapi(out: str) -> list[Reported]:
    """Read scripts/gates/goapi's output: one JSON object per finding.

    A row names the package directory, or go.mod for the module path, the kind of
    finding, and apidiff's message; a changed string constant also carries both
    values, which `keep` reads. The symbol of an incompatible change is the package
    directory, a dot and the object apidiff names, or the directory alone for a
    removed package. A module path that does not fit the major has none.
    """
    findings = []
    for line in filter(str.strip, out.splitlines()):
        row = load_json(line, "goapi")
        if not isinstance(row, dict):
            raise ValueError(f"not a line of goapi output: {line[:200]!r}")
        values = row.get("values")
        findings.append(
            Reported(
                row["path"],
                row["rule"],
                f"{row['path']}: {row['message']}",
                symbol=_go_symbol(row),
                values=None if values is None else (values[0], values[1]),
            )
        )
    return findings


def _go_symbol(row: dict[str, str]) -> str | None:
    """Return the symbol of a goapi row, as parse_goapi describes it."""
    if row["rule"] != "incompatible":
        return None
    name, colon, _ = row["message"].partition(": ")
    return f"{row['path']}.{name}" if colon else row["path"]


def _literal(value: str) -> str:
    """Return the string a double-quoted literal holds, or "" for any other literal."""
    try:
        text = json.loads(value)
    except ValueError:
        return ""
    return text if isinstance(text, str) else ""


# `griffe check -f oneline` prints `FILE:LINE: OBJECT: EXPLANATION` per breakage.
GRIFFE_LINE = re.compile(r"^(?P<path>[^:\s][^:]*):\d+: (?P<object>[^:\s]+): (?P<why>.+)$")


def parse_griffe(out: str) -> list[Reported]:
    """Read `griffe check -f oneline`: one breakage per line, its line number dropped.

    For a removed object griffe prints line 0, and for any other its line in the tree,
    which an edit above it would move. The symbol of a breakage is the dotted module of
    the file, a dot and the object, without the parameter griffe names in parentheses.
    """
    findings = []
    for line in out.splitlines():
        if not line.strip():
            continue
        if m := GRIFFE_LINE.match(line):
            message = f"{m['object']}: {m['why']}"
            symbol = _python_symbol(m["path"], m["object"])
            findings.append(Reported(m["path"], "incompatible", message, symbol=symbol))
        else:
            raise ValueError(f"not a line of griffe check -f oneline output: {line!r}")
    return findings


def _python_symbol(path: str, obj: str) -> str:
    """Return the dotted name of the object `obj` of the file `path`."""
    module = path.removeprefix("sdk/python/").removesuffix(".py").removesuffix("/__init__")
    name = obj.partition("(")[0]
    dotted = module.replace("/", ".")
    return dotted if name == "<module>" else f"{dotted}.{name}"


# A report declares a constant with a string value as `export const NAME = "VALUE";`.
STRING_CONSTANT = re.compile(
    r'^export (?:declare )?const (?P<name>[\w$]+) = (?P<value>"[^"\n]*");$'
)


def parse_api_reports(out: str) -> list[Reported]:
    """Read api_diff.py's TypeScript output: a JSON object per report with its messages,
    and one per report that lost declaration lines.

    Every message about a report is a finding: the compiler's, and api_diff.py's own,
    such as a committed report that is missing or differs from the generated one, a
    report it cannot read, a forgotten export, and a report no entry point has. So is
    every declaration line the report had at the last release and no longer has in
    the same declaration. The symbol of such a line is the entry point of the report,
    a dot and the declaration's name; a message about a report has none.
    """
    findings: list[Reported] = []
    for line in filter(str.strip, out.splitlines()):
        row = load_json(line, "api_diff.py ts")
        if not isinstance(row, dict) or not {"report", "messages"} <= row.keys():
            raise ValueError(f"not a line of api_diff.py ts output: {line[:200]!r}")
        report = row["report"]
        findings += [Reported(report, m["id"], m["text"]) for m in row["messages"]]
        added = {
            m["name"]: m["value"]
            for _, a in row.get("added", [])
            if (m := STRING_CONSTANT.match(a))
        }
        for head, gone in row.get("removed", []):
            findings.append(_removed(report, (head, gone), added))
    return findings


def _removed(report: str, declared: tuple[str, str], added: dict[str, str]) -> Reported:
    """Return the finding of a line the report no longer has in its declaration.

    The report of the entry point `./core/sign` is `core/sign.api.md`. A string
    constant whose new value the report declares also carries both values.
    """
    name, line = declared
    message = f"`{line.strip()}` is no longer declared"
    if line[:1].isspace():
        message += f" in `{name}`"
    symbol = f"./{report.removeprefix('sdk/ts/api/').removesuffix('.api.md')}.{name}"
    m = STRING_CONSTANT.match(line.strip())
    if m is None or m["name"] not in added:
        return Reported(report, "removed", message, symbol=symbol)
    values = (_literal(m["value"]), _literal(added[m["name"]]))
    return Reported(report, "removed", message, symbol=symbol, values=values)


API_FORMATS: dict[str, Format] = {
    # api_diff.py exits 0 when goapi printed nothing, and 1 when it printed a finding.
    "goapi": Format(
        parse_goapi,
        ran=frozenset({0}),
        found=frozenset({1}),
        keep=partial(kept, "go", "package.json"),
        line_refs=False,
    ),
    # api_diff.py exits 1, griffe's own code, when griffe reports a breakage.
    "griffe": Format(
        parse_griffe,
        ran=frozenset({0}),
        found=frozenset({1}),
        keep=partial(kept, "python", "sdk/python/pyproject.toml"),
        line_refs=False,
    ),
    # api_diff.py exits 0 whatever API Extractor reports.
    "api-extractor": Format(
        parse_api_reports,
        ran=frozenset({0}),
        keep=partial(kept, "ts", "sdk/ts/package.json"),
        line_refs=False,
    ),
}
