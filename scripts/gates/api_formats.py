"""The readers of the SDK API gates' output, one Format per gate, as formats.py has for the rest.

An API gate's command is scripts/gates/api_diff.py, which prints what the SDK's tool
reports. Each finding is one incompatible change, or, for Go, a module path that does
not fit the release's major. A finding has no line: it is about a symbol or a report,
and an edit elsewhere in a file must not change it. Each Format's `keep` is
api_rules.kept, which drops a version constant's new value within its major; the
readers decide nothing. ratchet.py reads API_FORMATS by the name a gate passes as
--format.

The module needs only the Python standard library.
"""

from __future__ import annotations

import json
import re

from api_rules import kept
from formats import Format, Reported


def parse_goapi(out: str) -> list[Reported]:
    """Read scripts/gates/goapi's output: one JSON object per finding.

    A row names the package directory, or go.mod for the module path, the kind of
    finding, and apidiff's message; a changed string constant also carries its
    symbol and both values, which `keep` reads.
    """
    findings = []
    for line in filter(str.strip, out.splitlines()):
        row = json.loads(line)
        values = row.get("values")
        findings.append(
            Reported(
                row["path"],
                row["rule"],
                f"{row['path']}: {row['message']}",
                symbol=row.get("symbol"),
                values=None if values is None else (values[0], values[1]),
            )
        )
    return findings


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

    For a removed object griffe prints line 0, and for any other an old line, so the
    number would only move the finding.
    """
    findings = []
    for line in out.splitlines():
        if not line.strip():
            continue
        if m := GRIFFE_LINE.match(line):
            findings.append(Reported(m["path"], "incompatible", f"{m['object']}: {m['why']}"))
        else:
            raise ValueError(f"not a line of griffe check -f oneline output: {line!r}")
    return findings


# A report declares a constant with a string value as `export const NAME = "VALUE";`.
STRING_CONSTANT = re.compile(
    r'^export (?:declare )?const (?P<name>[\w$]+) = (?P<value>"[^"\n]*");$'
)


def parse_api_reports(out: str) -> list[Reported]:
    """Read api_diff.py's TypeScript output: one JSON object per report under sdk/ts/api.

    Every message about a report is a finding: API Extractor's own, such as a
    committed report that is missing or differs from the code, and a report no entry
    point has. So is every declaration line the report had at the last release and
    no longer has in the same declaration.
    """
    findings = []
    for line in filter(str.strip, out.splitlines()):
        row = json.loads(line)
        if not isinstance(row, dict) or not {"report", "messages"} <= row.keys():
            raise ValueError(f"not a line of api_diff.py ts output: {line[:200]!r}")
        report = row["report"]
        findings += [Reported(report, m["id"], _message(m)) for m in row["messages"]]
        added = {
            m["name"]: m["value"]
            for _, a in row.get("added", [])
            if (m := STRING_CONSTANT.match(a))
        }
        for head, gone in row.get("removed", []):
            findings.append(_removed(report, head, gone, added))
    return findings


def _message(message: dict[str, str]) -> str:
    """Return a message's text; a stale report's names a temporary file, so it gets a fixed one."""
    if message["id"] == "console-api-report-not-copied":
        return (
            "the committed API report is missing or differs from the code: run "
            "`python3 scripts/gates/api_diff.py ts --update` and commit sdk/ts/api"
        )
    return message["text"]


def _removed(report: str, head: str, line: str, added: dict[str, str]) -> Reported:
    """Return the finding of a line the report no longer has in the declaration `head`."""
    message = f"`{line.strip()}` is no longer declared"
    if head != line:
        message += f" in `{head}`"
    m = STRING_CONSTANT.match(line.strip())
    if m is None or m["name"] not in added:
        return Reported(report, "removed", message)
    entry = "./" + report.removeprefix("sdk/ts/api/").removesuffix(".api.md")
    values = (_literal(m["value"]), _literal(added[m["name"]]))
    return Reported(report, "removed", message, symbol=f"{entry}.{m['name']}", values=values)


API_FORMATS: dict[str, Format] = {
    # api_diff.py exits 0 when goapi printed nothing, and 1 when it printed a finding.
    "goapi": Format(
        parse_goapi,
        ran=frozenset({0}),
        found=frozenset({1}),
        keep=lambda r: kept("go", r),
        line_refs=False,
    ),
    # api_diff.py exits 1, griffe's own code, when griffe reports a breakage.
    "griffe": Format(
        parse_griffe,
        ran=frozenset({0}),
        found=frozenset({1}),
        keep=lambda r: kept("python", r),
        line_refs=False,
    ),
    # api_diff.py exits 0 whatever API Extractor reports.
    "api-extractor": Format(
        parse_api_reports,
        ran=frozenset({0}),
        keep=lambda r: kept("ts", r),
        line_refs=False,
    ),
}
