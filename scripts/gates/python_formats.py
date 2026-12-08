"""The readers of the Python tools' output: ruff's, mypy's and ty's.

PYTHON_FORMATS holds them by format name; formats.py merges it into FORMATS. Each has a
test in test_ratchet_python.py that reads a real sample, recorded by testdata/record.sh.
"""

from __future__ import annotations

from format_model import OVER_LIMIT, Format, Reported, line_number, load_json, relpath


def parse_ruff(out: str) -> list[Reported]:
    """Read `ruff check` or `ruff format --check` run with `--output-format json`.

    Ruff prints one JSON array, `[]` when it finds nothing. A lint finding points
    at its line. A format finding (rule `unformatted`) is about the whole file:
    its location is the first place the formatter would change, which moves.
    """
    rows = load_json(out, "ruff")
    if not isinstance(rows, list):
        raise ValueError(f"ruff prints a JSON array: {out[:200]!r}")
    findings = []
    for f in rows:
        if not f.get("code"):
            raise ValueError(f"a ruff finding with no rule code: {f!r}")
        line = None if f["code"] == "unformatted" else line_number(f["location"]["row"])
        findings.append(Reported(relpath(f["filename"]), f["code"], f["message"], line))
    return findings


def parse_mypy(out: str) -> list[Reported]:
    """Read mypy run with `--output json`: one JSON object per line.

    Only errors are findings: a note explains an error or reports a revealed type.
    """
    findings = []
    for line in out.splitlines():
        if not line.strip():
            continue
        f = load_json(line, "mypy")
        if not isinstance(f, dict):
            raise ValueError(f"mypy prints one JSON object per line: {line!r}")
        if f["severity"] != "error":
            continue
        if not f.get("code"):
            raise ValueError(f"a mypy error with no error code: {line!r}")
        findings.append(
            Reported(relpath(f["file"]), f["code"], f["message"], line_number(f["line"]))
        )
    return findings


def parse_ty(out: str) -> list[Reported]:
    """Read ty run with `--output-format gitlab`, the JSON format that names a rule and a line.

    An error and a warning are findings; an info row (a revealed type) is not. A row's
    description starts with its rule, which the finding keeps in its own field.
    """
    rows = load_json(out, "ty")
    if not isinstance(rows, list):
        raise ValueError(f"ty prints a JSON array: {out[:200]!r}")
    findings = []
    for f in rows:
        rule = f.get("check_name")
        if not rule:
            raise ValueError(f"a ty diagnostic with no rule: {f!r}")
        if f["severity"] != "info":
            where = f["location"]
            line = line_number(where["positions"]["begin"]["line"])
            message = f["description"].removeprefix(f"{rule}: ")
            findings.append(Reported(relpath(where["path"]), rule, message, line))
    return findings


PYTHON_FORMATS: dict[str, Format] = {
    # Ruff exits 0 with no findings, 1 with findings, and 2 when it fails itself.
    "ruff": Format(parse_ruff, ran=frozenset({0}), found=frozenset({1}), sizes=(OVER_LIMIT,)),
    # Mypy exits 0 with no errors, 1 with errors, and 2 when it fails itself.
    "mypy": Format(parse_mypy, ran=frozenset({0}), found=frozenset({1})),
    # ty exits 0 with no error (a warning too), 1 with an error, and 2 when it fails itself.
    "ty": Format(parse_ty, ran=frozenset({0}), found=frozenset({1})),
}
