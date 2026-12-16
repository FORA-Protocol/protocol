"""The readers of the output of this repository's own scanners, of jscpd and of checkmake.

SCAN_FORMATS holds them by format name; formats.py merges it into FORMATS. The `lines`
format has a test in test_ratchet.py, `jscpd` in test_ratchet_jscpd.py, `checkmake`
in test_ratchet_checkmake.py,
which runs its gate with the real tool.
"""

from __future__ import annotations

import hashlib
import json
import re

from format_model import Format, Reported, relpath

# The `lines` format, printed by a scanner written in this repository: one
# `path<TAB>line<TAB>rule<TAB>size<TAB>message` row per finding. The line is the
# 1-based line the finding points at, or `-` for a finding about the whole file;
# the size is a whole number, or `-` for none. The ratchet reads the text of the
# line a row names, as it does for every tool, so a scanner's finding moves with
# its line. The scanner states a size itself, so its message is taken as it is
# and never measured.
LINE_FIELDS = 5
LINE_ROW = "path<TAB>line<TAB>rule<TAB>size<TAB>message"


def _whole_or_none(text: str) -> int | None:
    """Return a field's `text` as a whole number, None for `-`, or refuse anything else."""
    if text == field(None):
        return None
    if not text.isdigit():
        raise ValueError(f"not a whole number or -: {text!r}")
    return int(text)


def field(number: int | None) -> str:
    """Return a line or size field of the `lines` format: the number, or `-` for none."""
    return "-" if number is None else str(number)


def row(
    path: str, rule: str, message: str, size: int | None = None, *, line: int | None = None
) -> str:
    """Return one row of ratchet.py's `lines` format; with no `line`, it is about the file."""
    return f"{path}\t{field(line)}\t{rule}\t{field(size)}\t{message}"


def parse_lines(out: str) -> list[Reported]:
    """Read `path<TAB>line<TAB>rule<TAB>size<TAB>message` rows; blank lines are ignored."""
    findings = []
    for row in out.splitlines():
        if not row.strip():
            continue
        parts = row.split("\t", LINE_FIELDS - 1)
        try:
            if len(parts) != LINE_FIELDS:
                raise ValueError(f"{len(parts)} fields")
            path, line, rule, size, message = parts
            number, measured = _whole_or_none(line), _whole_or_none(size)
            if number == 0:
                raise ValueError("line 0: lines count from 1")
        except ValueError as exc:
            raise ValueError(f"not a {LINE_ROW} line ({exc}): {row!r}") from exc
        findings.append(Reported(relpath(path), rule, message, line=number, size=measured))
    return findings


CLONE_DIGEST_CHARS = 16
# What precedes the hash at the end of a clone's message.
FRAGMENT = ", fragment "
# A clone's message, as `parse_jscpd` writes it: the file of its other copy, unless that
# is the clone's own, and the hash of the fragment jscpd reports, the one part of its
# identity that names neither of its files. carry.py carries a clone's entry by the hash,
# to the files git reports the clone's two renamed or copied to; `parse_jscpd` says when
# jscpd does not report the same hash.
CLONE = re.compile(
    r"^duplicated (?:in (?P<other>.+)|within this file)"
    + re.escape(FRAGMENT)
    + r"(?P<digest>[0-9a-f]+)$"
)


def parse_jscpd(out: str) -> list[Reported]:
    """Read a jscpd JSON report (`--reporters json`) as one finding per clone.

    A clone is identified by its two files and a hash of the fragment jscpd
    reports, never by its lines: the finding's path is the file that sorts first,
    and its message names the other file and the hash. jscpd compares tokens, so
    it reports one clone for two copies that differ only in whitespace, and the
    hash is taken with all whitespace removed, so reindenting or rewrapping a copy
    keeps its entry. Nothing else about the fragment is stable: it is the copy in
    the file jscpd reads later, and it runs one token past the duplicated code. A
    rename or a move that changes the order jscpd reads the two files in, or an
    edit to the token after that copy, gives the clone a new hash, and no `record`
    carries its entry to it. Repeats of one fragment are counted.
    """
    try:
        duplicates = json.loads(out)["duplicates"]
        clones = [
            (d["firstFile"]["name"], d["secondFile"]["name"], d["fragment"]) for d in duplicates
        ]
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise ValueError(f"not a jscpd JSON report: {exc!r}") from exc
    findings = []
    for first, second, fragment in clones:
        a, b = sorted((relpath(first), relpath(second)))
        digest = hashlib.sha256("".join(fragment.split()).encode()).hexdigest()
        where = "within this file" if a == b else f"in {b}"
        message = f"duplicated {where}{FRAGMENT}{digest[:CLONE_DIGEST_CHARS]}"
        findings.append(Reported(a, "clone", message))
    return findings


# This repository's scanners exit 0 whatever they find; any other exit is a crash.
LINES = Format(parse_lines, ran=frozenset({0}), line_refs=False)

SCAN_FORMATS: dict[str, Format] = {
    "lines": LINES,
    # The suppression scanner's rows, read as `lines`; carry.py moves their entries
    # differently.
    "suppressions": LINES,
    # jscpd exits 1 when the duplication exceeds its threshold, and also when it
    # crashes; a crash writes no report, which the parser refuses.
    "jscpd": Format(parse_jscpd, ran=frozenset({0}), found=frozenset({1})),
    # gate-make-lint.sh has checkmake print `lines` rows. It exits 1 when it reports
    # something, and also when it cannot read a file, which prints no row.
    "checkmake": Format(parse_lines, ran=frozenset({0}), found=frozenset({1}), line_refs=False),
}
