"""The readers of the SDK API gates' output, one Format per gate, as formats.py has for the rest.

An API gate's command is scripts/gates/api_diff.py, which prints what the SDK's tool
reports. Each finding is one incompatible change, or one reason the tool refused the
tree. A finding has no line: it is about a symbol or a report, and an edit elsewhere
in a file must not change it. Each Format's `keep` is api_rules.kept, which drops a
version constant's new value within its major; the readers decide nothing. ratchet.py
reads API_FORMATS by the name a gate passes as --format.

The module needs only the Python standard library.
"""

from __future__ import annotations

import json
import re
from functools import cache

from api_rules import kept
from formats import Format, Reported
from scope import run

# apidiff's words for a constant whose value changed.
VALUE_CHANGED = re.compile(r"^(?P<object>\S+): value changed from (?P<old>.+) to (?P<new>.+)$")
# A reason gorelease gives for a release it cannot suggest or accept that the
# per-package changes already report, or that is only about its suggestion: it
# compared against an older release than the newest it knows of.
REPORTED_REASONS = (
    "Incompatible changes were detected.",
    "There are incompatible changes.",
    "Can only suggest a release version when compared against the most recent version",
)


@cache
def go_module() -> str:
    """Return the module path of the tree's go.mod, as the go command reads it."""
    proc = run(["go", "list", "-m"])
    if proc.returncode != 0:
        raise ValueError(f"go list -m failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def package_directory(import_path: str) -> str:
    """Return the directory of the package `import_path` within the tree's module."""
    return import_path.removeprefix(go_module()).removeprefix("/") or "."


def _summary(lines: list[str]) -> list[Reported]:
    """Return a finding for the reason gorelease gives under its summary, if it gives one."""
    for i, line in enumerate(lines):
        if line == "Cannot suggest a release version." or line.endswith(
            "is not a valid semantic version for this release."
        ):
            reason = " ".join(lines[i + 1 :]).strip()
            if not reason.startswith(REPORTED_REASONS):
                return [Reported("go.mod", "release", f"{line} {reason}")]
    return []


def parse_gorelease(out: str) -> list[Reported]:
    """Read gorelease's report: a `# PACKAGE` section per package, then `# summary`.

    Each line under a package's `## incompatible changes` is a finding about that
    package, named by its directory in the module; so is each line under its
    `## errors in ... version:`. Each line under `# diagnostics` is a finding about
    go.mod, and so is the reason the summary gives for refusing the release, unless
    the per-package findings already report it.
    """
    findings: list[Reported] = []
    package, section, summary = "", "", []
    for line in out.splitlines():
        if line.startswith("# "):
            package, section = line[2:], ""
        elif line.startswith("## "):
            section = line[3:]
        elif not line.strip():
            continue
        elif package == "summary":
            summary.append(line)
        elif package == "diagnostics":
            findings.append(Reported("go.mod", "diagnostic", line))
        elif section == "incompatible changes" or section.startswith("errors in"):
            findings.append(_change(package, section, line))
        elif section != "compatible changes":
            raise ValueError(f"not a line of gorelease's report: {line!r}")
    return findings + _summary(summary)


def _change(package: str, section: str, line: str) -> Reported:
    """Return the finding of one line of a package's section of gorelease's report."""
    directory = package_directory(package)
    rule = "incompatible" if section == "incompatible changes" else "error"
    if m := VALUE_CHANGED.match(line):
        symbol = f"{directory}.{m['object']}"
        return Reported(
            directory,
            rule,
            f"{symbol}: {line.split(': ', 1)[1]}",
            symbol=symbol,
            values=(_literal(m["old"]), _literal(m["new"])),
        )
    return Reported(directory, rule, f"{directory}: {line}")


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
    no longer has.
    """
    findings = []
    for line in filter(str.strip, out.splitlines()):
        row = json.loads(line)
        if not isinstance(row, dict) or not {"report", "messages"} <= row.keys():
            raise ValueError(f"not a line of api_diff.py ts output: {line[:200]!r}")
        report = row["report"]
        findings += [Reported(report, m["id"], _message(m)) for m in row["messages"]]
        added = {
            m["name"]: m["value"] for a in row.get("added", []) if (m := STRING_CONSTANT.match(a))
        }
        for gone in row.get("removed", []):
            findings.append(_removed(report, gone, added))
    return findings


def _message(message: dict[str, str]) -> str:
    """Return a message's text; a stale report's names a temporary file, so it gets a fixed one."""
    if message["id"] == "console-api-report-not-copied":
        return (
            "the committed API report is missing or differs from the code: run "
            "`python3 scripts/gates/api_diff.py ts --update` and commit sdk/ts/api"
        )
    return message["text"]


def _removed(report: str, line: str, added: dict[str, str]) -> Reported:
    """Return the finding of a declaration line the report no longer has."""
    message = f"`{line.strip()}` is no longer declared"
    m = STRING_CONSTANT.match(line.strip())
    if m is None or m["name"] not in added:
        return Reported(report, "removed", message)
    entry = "./" + report.removeprefix("sdk/ts/api/").removesuffix(".api.md")
    values = (_literal(m["value"]), _literal(added[m["name"]]))
    return Reported(report, "removed", message, symbol=f"{entry}.{m['name']}", values=values)


API_FORMATS: dict[str, Format] = {
    # api_diff.py exits 0 when gorelease accepts the release, and 1 when it does not.
    "gorelease": Format(
        parse_gorelease,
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
