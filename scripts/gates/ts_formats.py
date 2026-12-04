"""The readers of the TypeScript tools' output: biome, tsc and the Astro checker.

TS_FORMATS holds them by format name; formats.py merges it into FORMATS. Each has a test
in test_ratchet_ts.py or test_ratchet_astro.py that reads a real sample, recorded by
testdata/record.sh.
"""

from __future__ import annotations

import re
from pathlib import Path

from format_model import Format, Reported, line_number, load_json, relpath, size_pattern
from scope import REPO_ROOT


def parse_biome(out: str) -> list[Reported]:
    """Read biome's `--reporter=json` output.

    Every diagnostic is a finding, whatever its severity: an info-level suggestion
    counts like an error, so the gate holds new code to zero diagnostics. A
    diagnostic's category ("format", "lint/style/useConst", ...) is its rule. A
    format diagnostic is about the whole file, and has no line. Output that lists
    fewer diagnostics than its summary counts, or says it left some out, is
    refused, because the missing ones would read as fixed.
    """
    report = load_json(out, "biome")
    if not isinstance(report, dict) or "summary" not in report or "diagnostics" not in report:
        raise ValueError(f"a biome report has a summary and diagnostics: {out[:200]!r}")
    summary = report["summary"]
    diagnostics = report["diagnostics"]
    counted = int(summary["errors"]) + int(summary["warnings"]) + int(summary["infos"])
    if summary.get("diagnosticsNotPrinted") or len(diagnostics) != counted:
        raise ValueError(
            f"biome listed {len(diagnostics)} of the {counted} diagnostics it counted "
            f"and left {summary.get('diagnosticsNotPrinted')} out; pass --max-diagnostics=none"
        )
    findings = []
    for d in diagnostics:
        line = None if d["category"] == "format" else d["location"].get("start", {}).get("line")
        path = relpath(d["location"]["path"])
        findings.append(Reported(path, d["category"], d["message"], line_number(line)))
    return findings


def outside_dependencies(r: Reported) -> bool:
    """Return whether `r` is outside every node_modules directory: this repository's code.

    tsc also checks a dependency's TypeScript source (Starlight ships it), which an upgrade
    rewrites. tsc-projects.sh still refuses an unresolved import from tsc's whole output.
    """
    return "node_modules" not in Path(r.path).parts


TSC_LINE = re.compile(
    r"^(?P<path>.+)\((?P<line>\d+),\d+\): (?:error|warning) (?P<rule>TS\d+): (?P<message>.*)$"
)


def parse_tsc(out: str) -> list[Reported]:
    """Read tsc's `--pretty false` output.

    A diagnostic is `path(line,col): error TSnnnn: message`, followed by indented
    lines that elaborate it; those are joined into the message. The repository's
    absolute path, which tsc prints inside some type names, is removed from every
    line, so the message is the same on every machine. A diagnostic with no file
    (a bad tsconfig, for one) is refused, because it means the check did not run.
    """
    findings: list[Reported] = []
    root = REPO_ROOT.as_posix() + "/"
    for line in out.splitlines():
        if not line.strip():
            continue
        if line.startswith(" ") and findings:
            last = findings.pop()
            joined = f"{last.message} {line.strip().replace(root, '')}"
            findings.append(Reported(last.path, last.rule, joined, last.line))
            continue
        m = TSC_LINE.match(line)
        if m is None:
            raise ValueError(f"not a tsc diagnostic line: {line!r}")
        message = m["message"].replace(root, "")
        findings.append(Reported(relpath(m["path"]), m["rule"], message, int(m["line"])))
    return findings


def parse_astro_check(out: str) -> list[Reported]:
    """Read the JSON report website/scripts/astro-check.mjs prints.

    The report lists the .astro files the checker read (`checked`) and every
    diagnostic it reported, whatever its severity, each with its path, 1-based
    line, code (`ts(2322)`) and message. The code is the rule. The repository's
    absolute path, which a type name in a message can hold, is removed, as for
    tsc. A report that checked no file is refused, because it means the check
    did not run.
    """
    report = load_json(out, "astro-check")
    if not isinstance(report, dict) or not report.get("checked"):
        raise ValueError(f"an astro-check report lists the files it checked: {out[:200]!r}")
    root = REPO_ROOT.as_posix() + "/"
    return [
        Reported(relpath(d["path"]), d["code"], d["message"].replace(root, ""), int(d["line"]))
        for d in report["diagnostics"]
    ]


BIOME_SIZES = (
    size_pattern(r"\btoo many lines \((?P<size>\d+)\)"),  # noExcessiveLinesPerFunction
    size_pattern(r"\bFunction has (?P<size>\d+) parameters\b"),  # useMaxParams
    size_pattern(r"\bExcessive complexity of (?P<size>\d+) detected\b"),  # cognitive complexity
)


TS_FORMATS: dict[str, Format] = {
    # biome exits 1 when it reports an error (with --error-on-warnings, a warning).
    # An info-level diagnostic leaves the exit code at 0.
    "biome": Format(parse_biome, ran=frozenset({0}), found=frozenset({1}), sizes=BIOME_SIZES),
    # `tsc --noEmit` exits 2 when it reports a diagnostic in a file, and 1 when
    # it cannot read its project. Node exits 1 on an uncaught exception, so exit 1
    # is a failed run.
    "tsc": Format(parse_tsc, ran=frozenset({0}), found=frozenset({2}), keep=outside_dependencies),
    # website/scripts/astro-check.mjs exits 1 when it reports a diagnostic, 3 when an
    # import does not resolve, and Node exits 1 on an uncaught exception with no
    # report, which the parser refuses.
    "astro-check": Format(parse_astro_check, ran=frozenset({0}), found=frozenset({1})),
}
