#!/usr/bin/env python3
"""List every inline suppression in the hand-written code, for the suppression gate.

AGENTS.md forbids silencing a finding inline: an exclusion goes in the tool's
config, with its reason. This script finds the inline forms in every file
scope.py puts in scope, and prints one `path<TAB>line<TAB>kind<TAB>-<TAB>inline
suppression` row for each, in ratchet.py's `lines` format, with the number of
the line the suppression is on. The ratchet reads that line's text, so a
suppression is identified by its file, its kind and the text of its line: moving
the line within its file keeps its baseline entry, and editing it makes a new
one. The gate reads the rows as the `suppressions` format, whose entries never
move to another file (carry.py). The row carries no size, so no number in the
line is measured. Lines are counted by scope.lines, as the ratchet counts them.

KINDS lists each language's own forms, and JSCPD_IGNORE the form of every language,
each written to the grammar of the tool that reads it:
- Go: `//nolint`, which golangci-lint reads after any further `/`s and spaces;
  `//lint:ignore` and `//lint:file-ignore`, which its `unused` linter reads;
  `//revive:disable` in each of its forms, which revive reads; and
  `//gocognit:ignore` and `//gocyclo:ignore`, which those two linters read on a
  function. `#nosec` in a comment and `//gosec:disable` are gosec's forms:
  .golangci.yml turns both off (gosec's `nosec` setting), and the gate lists
  them anyway, so that changing that setting cannot let one in.
- Python: `# noqa` in any letter case, the file-wide `# ruff: noqa` and
  `# flake8: noqa`, and ruff's own `# ruff: ignore[...]` for a line,
  `# ruff: file-ignore[...]` for a file and `# ruff: disable[...]` for a range,
  which ruff reads; the isort action comments (`# isort: skip` anywhere in a
  comment, `skip_file` and `off`), which ruff's import sorting reads;
  `# fmt: off`, `# fmt: skip` and `# yapf: disable`, which ruff's formatter
  reads; and `# type: ignore` and `# ty: ignore`, which mypy and ty read, a
  `# mypy:` inline config line, and `no_type_check` on any line of code that
  names it, which takes in the decorator under any name and the import that
  binds it, which mypy and ty read.
- TypeScript and JavaScript: `biome-ignore`, which biome reads; `@ts-ignore`,
  `@ts-expect-error` and `@ts-nocheck` (in any letter case), which tsc reads;
  and `eslint-disable`. Each is found in a line or a block comment, and at the
  start of any line of a block comment, after any `*`s or `/`s: tsc reads the
  last such line, biome any. Both languages have the double assertion through
  `unknown` (`as unknown as`, `(x as unknown) as`), which turns off the
  compiler's check that the two types overlap; TypeScript also has the
  angle-bracket `<unknown>` form.
- Astro: the TypeScript forms, in the frontmatter, a script, a template
  expression (`{/* ... */}`) or a style block, and `biome-ignore` in an HTML
  comment (`<!-- biome-ignore ... -->`), which biome reads in the template.
- Make: none of its own. checkmake reads no suppression comment, only an ini file,
  and gate-make-lint.sh gives it an empty one.
- Every language, shell and Make included: jscpd's two markers, `jscpd:ignore-` followed by
  `start` or `end`, which hide the code between them from jscpd and so from the
  duplication gate. The scanner reads exactly the languages that gate reads (a
  test holds it). jscpd finds the markers as bare text, in their letter case,
  before it reads the language around them, and honors one that a `#` comment
  quotes, so JSCPD_IGNORE finds a marker anywhere on a line, in a string too,
  where jscpd would not honor it; a file that names one builds it from parts.

Each form is read where its tool reads it. A comment form is matched only against
the comments the file's own lexer finds (lexers.py: tokenize for Python, the Go
scanner, the TypeScript parser), one line of a comment at a time, so a marker inside
a string or other literal is never counted, and one in a comment is counted wherever
the comment starts, right after a closing quote included. A code form is matched
only against the code, with comments and literals blanked out. Text no reader reads,
an Astro template and its styles, is matched against every form, so a form there is
counted wherever it appears, and a component that names one there builds it from
parts. The Astro compiler finds the frontmatter and the scripts, which the TypeScript
parser reads.

Usage: inline_suppressions.py   (prints the rows; exits 0)
"""

from __future__ import annotations

import re
import sys
from typing import TYPE_CHECKING, Literal, NamedTuple

from lexers import lex
from scan_formats import row
from scope import ToolError, lines, sources

if TYPE_CHECKING:
    from lexers import Lexed


class Form(NamedTuple):
    """A suppression form: its kind, its pattern, and whether it is read in comments or code."""

    kind: str
    pattern: re.Pattern[str]
    reads: Literal["comment", "code"] = "comment"


# A comment in the C family: `//`, `///`, `/*` or `/**`, or the start of a line
# inside a block comment, after any `*`s or `/`s that open it.
C_COMMENT = r"(?:/[/*]+|^\s*[/*]*)\s*"
HASH = r"#\s*"

UNKNOWN_ASSERTION = Form(
    "unknown-assertion", re.compile(r"(?<![\w$.)\]])<\s*unknown\s*>\s*[\w$(<\[]"), "code"
)
JS_KINDS = (
    Form("biome-ignore", re.compile(C_COMMENT + r"biome-ignore\b")),
    Form("ts-ignore", re.compile(C_COMMENT + r"@ts-ignore\b")),
    Form("ts-expect-error", re.compile(C_COMMENT + r"@ts-expect-error\b")),
    Form("ts-nocheck", re.compile(C_COMMENT + r"@ts-nocheck\b", re.IGNORECASE)),
    Form("eslint-disable", re.compile(C_COMMENT + r"eslint-disable")),
    Form("as-unknown-as", re.compile(r"\bas\s+unknown\s*\)*\s+as\b"), "code"),
)
KINDS: dict[str, tuple[Form, ...]] = {
    "go": (
        Form("nolint", re.compile(r"//[/\s]*nolint\b")),
        Form("lint-ignore", re.compile(r"//lint:ignore\b")),
        Form("lint-file-ignore", re.compile(r"//lint:file-ignore\b")),
        Form("revive-disable", re.compile(r"//\s*revive:disable\b")),
        Form("gocognit-ignore", re.compile(r"//gocognit:ignore\b")),
        Form("gocyclo-ignore", re.compile(r"//gocyclo:\s*ignore\b")),
        Form("nosec", re.compile(r"#nosec\b")),
        Form("gosec-disable", re.compile(r"//gosec:disable\b")),
    ),
    "python": (
        Form("noqa", re.compile(HASH + r"noqa\b", re.IGNORECASE)),
        Form("file-noqa", re.compile(HASH + r"(?:ruff|flake8)\s*:\s*noqa\b", re.IGNORECASE)),
        Form("ruff-ignore", re.compile(HASH + r"ruff\s*:\s*ignore\b")),
        Form("ruff-file-ignore", re.compile(HASH + r"ruff\s*:\s*file-ignore\b")),
        Form("ruff-disable", re.compile(HASH + r"ruff\s*:\s*disable\b")),
        # ruff's import sorting reads a skip comment anywhere in a comment, and the
        # skip_file and off comments only as written, so this also lists some it does not.
        Form("isort-skip", re.compile(r"#.*isort:\s*(?:skip|off)")),
        Form("fmt-off", re.compile(HASH + r"fmt:\s*(?:off|skip)\b")),
        Form("yapf-disable", re.compile(HASH + r"yapf:\s*disable\b")),
        Form("type-ignore", re.compile(HASH + r"type:\s*ignore\b")),
        Form("mypy-config", re.compile(HASH + r"mypy:")),
        Form("ty-ignore", re.compile(HASH + r"ty:\s*ignore\b")),
        Form("no-type-check", re.compile(r"\bno_type_check\b"), "code"),
    ),
    "typescript": (*JS_KINDS, UNKNOWN_ASSERTION),
    "javascript": JS_KINDS,
    "astro": (
        *JS_KINDS,
        UNKNOWN_ASSERTION,
        Form("biome-ignore", re.compile(r"<!--\s*biome-ignore\b")),
    ),
    # Shell has no tool that reads a suppression of its own; jscpd reads JSCPD_IGNORE.
    "shell": (),
    "make": (),
}
# jscpd's markers, matched as jscpd matches them: the bare text, in its letter case,
# with nothing asked of what comes before or after it.
JSCPD_IGNORE = Form("jscpd-ignore", re.compile(r"jscpd:ignore-(?:start|end)"))


def suppressions(language: str, text: str, lexed: Lexed) -> list[tuple[str, int]]:
    """Return the (kind, 1-based line number) of each suppression in `text`.

    `lexed` is the file's comments and code (lexers.py); each form of `language` is
    matched against what it reads, and JSCPD_IGNORE against the raw lines.
    """
    # Text no reader reads, such as an Astro template, is matched against every form,
    # comment and code alike: a form there counts wherever it appears.
    read = {
        "comment": lexed.comments + lexed.unread,
        "code": list(enumerate(lexed.code, start=1)) + lexed.unread,
    }
    found = {
        (number, form.kind)
        for form in KINDS[language]
        for number, line in read[form.reads]
        if form.pattern.search(line)
    }
    found |= {
        (number, JSCPD_IGNORE.kind)
        for number, line in enumerate(lines(text), start=1)
        if JSCPD_IGNORE.pattern.search(line)
    }
    # In line order, and within a line by kind name: the ratchet counts the rows
    # (baseline.State), so their order is only for a reader.
    return [(kind, number) for number, kind in sorted(found)]


def main() -> int:
    """Print one `path<TAB>line<TAB>kind<TAB>-<TAB>inline suppression` row per suppression."""
    files = list(sources("inline-suppressions"))
    try:
        lexed = lex(files)
    except ToolError as err:
        raise SystemExit(f"inline_suppressions: {err}") from err
    for source in files:
        for kind, number in suppressions(source.language, source.text, lexed[source.path]):
            print(row(source.path, kind, "inline suppression", line=number))
    return 0


if __name__ == "__main__":
    sys.exit(main())
