"""The readers of golangci-lint's output, for the Go lint and format gates, as
formats.py has for the other tools.

`golangci-lint run` prints one JSON report per Go module, and `golangci-lint fmt
--diff` a diff of each file it would rewrite. Each reader turns that into the
findings formats.py models, and ratchet.py reads GOLANGCI_FORMATS by the name a gate
passes as --format. test_ratchet_go.py reads a real sample of each output, recorded
by testdata/record.sh.

The module needs only the Python standard library.
"""

from __future__ import annotations

import re

from formats import OVER_LIMIT, Format, Reported, line_number, load_json, relpath, size_pattern

# golangci-lint's formatters. `golangci-lint run` reports their findings next to
# the linters'; the lint gate drops them, because the format gate reports them.
GOLANGCI_FORMATTERS = frozenset({"gci", "gofmt", "gofumpt", "goimports", "golines", "swaggo"})


def parse_golangci_json(out: str) -> list[Reported]:
    """Read `golangci-lint run --output.json.path=stdout` per Go module: one report per line."""
    if not (reports := [line for line in out.splitlines() if line.strip()]):
        raise ValueError("golangci-lint printed no report")
    found = []
    for line in reports:
        report = load_json(line, "golangci-lint")
        issues = report.get("Issues", False) if isinstance(report, dict) else False
        if issues is not None and not isinstance(issues, list):
            raise ValueError(f"not a golangci-lint report with an Issues list: {line[:200]!r}")
        found += [
            Reported(
                relpath(i["Pos"]["Filename"]),
                i["FromLinter"],
                i["Text"],
                line_number(i["Pos"]["Line"]),
            )
            for i in issues or []
        ]
    return found


GOLANGCI_FMT_FILE = re.compile(r"^diff (\S+)\.orig (\S+)$")
DIFF_LINE = re.compile(r"^(?:--- |\+\+\+ |@@ |[ +\-\\]|$)")


def parse_golangci_fmt_diff(out: str) -> list[Reported]:
    """Read `golangci-lint fmt --diff`: one finding for each file it would rewrite.

    Each file's diff opens with a `diff FILE.orig FILE` line. Any line that is
    neither that nor a line of a unified diff is refused.
    """
    findings = []
    for line in out.splitlines():
        m = GOLANGCI_FMT_FILE.match(line)
        if m:
            findings.append(
                Reported(relpath(m.group(2)), "golangci-lint fmt", "file is not formatted")
            )
        elif not findings or not DIFF_LINE.match(line):
            raise ValueError(f"not a line of golangci-lint fmt --diff output: {line!r}")
    return findings


GOLANGCI_SIZES = (
    OVER_LIMIT,  # funlen
    size_pattern(r"\bThe line is (?P<size>\d+) characters\b"),  # lll
    size_pattern(r"\bcomplexity (?P<size>\d+) of func\b"),  # gocognit, gocyclo
    size_pattern(r"\bcomplexity for function \S+ is (?P<size>\d+),"),  # cyclop
    size_pattern(r"\(complexity: (?P<size>\d+)\)"),  # nestif
    size_pattern(r"\bmax \d+ but got (?P<size>\d+)\b"),  # revive argument-limit
    size_pattern(r"\bMaintainability Index: (?P<size>\d+)\b", lower_is_worse=True),  # maintidx
)
# maintidx also prints the two values its index is computed from; the index is
# the one the baseline holds.
GOLANGCI_UNSTABLE = (re.compile(r"\b(?:Cyclomatic Complexity|Halstead Volume): (?P<drop>[\d.]+)"),)

GOLANGCI_FORMATS: dict[str, Format] = {
    # golangci-lint exits 1 when it reports an issue; any other non-zero code is a
    # failed run. The lint gate leaves the formatters' issues to the format gate.
    "golangci-lint": Format(
        parse_golangci_json,
        ran=frozenset({0}),
        found=frozenset({1}),
        keep=lambda r: r.rule not in GOLANGCI_FORMATTERS,
        sizes=GOLANGCI_SIZES,
        unstable=GOLANGCI_UNSTABLE,
    ),
    # `golangci-lint fmt --diff` exits 1 when it prints a diff.
    "golangci-lint-fmt": Format(parse_golangci_fmt_diff, ran=frozenset({0}), found=frozenset({1})),
}
