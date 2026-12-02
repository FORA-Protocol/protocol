"""Where each hand-written file's comments and code are, as its language's lexer reads them.

The inline-suppression gate counts a comment form only in a comment and a code form
only in code, so it asks each language's own lexer where those are instead of
guessing from quote characters. A reader returns spans, the start and end of each
comment and each literal, in its lexer's own unit:
- Python: the standard library's tokenize, in rows and columns.
- Go: the standard library's go/scanner, through the command scripts/gates/gocomments,
  in bytes.
- TypeScript and JavaScript: the TypeScript compiler's parser, through
  scripts/gates/ts-comments.mjs, in UTF-16 code units. The parser also reads a regular
  expression or a template literal, which a scanner alone cannot tell from division
  or a string.
- Astro: the frontmatter, and each `<script>` block whose tags stand on lines of
  their own, are TypeScript and read by the TypeScript parser. Each other line, the
  template and its style blocks, is one comment, so a form counts anywhere there.
- Shell: nothing; the gate reads only jscpd's markers there, on the raw lines.

`lex` turns each reader's spans into a Lexed, in one place: the text of each comment,
one entry per line with its 1-based line number, and the code, line by line, with
every comment and literal replaced by spaces. Lines are split and numbered as
scope.lines splits them, so the numbers are the ratchet's. A source holding a line
end scope.lines does not split at, U+2028 or U+2029, is refused before any reader
runs: a reader would count lines there that the ratchet does not.

A source a reader refuses (it does not tokenize, scan or parse) stops the gate with
the reader's message: every file in scope is one the language's own tools read, so a
refusal is a fault to fix, and the gate never falls back to a guess.

The module needs only the Python standard library; the Go and TypeScript readers need
the go command and Node.js with the gates' npm packages, which the gates already
require.
"""

from __future__ import annotations

import bisect
import io
import json
import re
import sys
import tokenize
from dataclasses import replace
from itertools import accumulate
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, NoReturn

from scope import ToolError, lines, run

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from scope import Source

GATES = Path(__file__).parent
# The two commands, from the repository root: the Go comment reader's module, and the
# TypeScript one's script, in scripts/gates.
GO_LEXER_DIR = "scripts/gates/gocomments"
TS_LEXER_NAME = "ts-comments.mjs"
GO_LEXER = GATES.parent.parent / GO_LEXER_DIR
TS_LEXER = GATES / TS_LEXER_NAME

# The tokens whose text is a comment or a literal, by tokenize's names; the f-string
# and t-string parts exist only in the Python versions that have them. CI's Python,
# 3.12, is the reference: before it, an f-string is one STRING token.
PYTHON_LITERALS = {"STRING"} | {
    f"{prefix}STRING_{part}" for prefix in "FT" for part in ("START", "MIDDLE", "END")
}
# Astro's TypeScript: the frontmatter between its fences, and a script block between
# its tags, each on a line of its own.
FENCE = re.compile(r"^---$")
SCRIPT_OPEN = re.compile(r"^\s*<script\b[^>]*>\s*$")
SCRIPT_CLOSE = re.compile(r"^\s*</script>\s*$")
# The line ends a language counts and scope.lines does not. A carriage return is not
# one of them: scope.read reads with universal newlines, so it arrives as a newline.
FOREIGN_LINE_ENDS = ("\u2028", "\u2029")

Span = tuple[int, int]


class Lexed(NamedTuple):
    """A file's comments, as (line number, text) per line, and its code, line by line."""

    comments: list[tuple[int, str]]
    code: list[str]


class Spans(NamedTuple):
    """Where a source's comments and literals are, as character offsets into its text."""

    comments: list[Span]
    literals: list[Span]


def lex(sources: list[Source]) -> dict[str, Lexed]:
    """Return the Lexed of each of `sources`, by path.

    A language with no reader in READERS stops the gate with a KeyError before any
    reader runs, as scope.py's other tables do.
    """
    by_language: dict[str, list[Source]] = {}
    for source in sources:
        by_language.setdefault(source.language, []).append(source)
    readers = [(READERS[language], files) for language, files in by_language.items()]
    for source in sources:
        if any(end in source.text for end in FOREIGN_LINE_ENDS):
            refuse(f"{source.path}: a line ends in U+2028 or U+2029, which scope.lines keeps")
    found: dict[str, Spans] = {}
    for reader, files in readers:
        found |= reader(files)
    return {s.path: derive(s.text, found[s.path]) for s in sources}


def derive(text: str, spans: Spans) -> Lexed:
    """Return the Lexed of `text` from the spans of its comments and literals."""
    starts = [0, *accumulate(len(line) + 1 for line in lines(text))]
    comments = []
    for start, end in sorted(spans.comments):
        first = bisect.bisect_right(starts, start)
        comments += [(first + i, part) for i, part in enumerate(text[start:end].split("\n"))]
    code = list(text)
    for start, end in spans.comments + spans.literals:
        code[start:end] = [c if c == "\n" else " " for c in text[start:end]]
    return Lexed(comments, lines("".join(code)))


def python(sources: list[Source]) -> dict[str, Spans]:
    """Return the Spans of each Python source, by path, from tokenize."""
    return {source.path: python_spans(source) for source in sources}


def python_spans(source: Source) -> Spans:
    """Return the Spans of a Python source, from tokenize's rows and columns."""
    starts = [0, *accumulate(len(line) + 1 for line in lines(source.text))]
    found = Spans([], [])
    try:
        for token in tokenize.generate_tokens(io.StringIO(source.text).readline):
            name = tokenize.tok_name[token.type]
            if name == "COMMENT" or name in PYTHON_LITERALS:
                (row, col), (end_row, end_col) = token.start, token.end
                span = (starts[row - 1] + col, starts[end_row - 1] + end_col)
                (found.comments if name == "COMMENT" else found.literals).append(span)
    except (tokenize.TokenError, SyntaxError) as err:
        refuse(f"{source.path}: tokenize: {err}")
    return found


def go(sources: list[Source]) -> dict[str, Spans]:
    """Return the Spans of each Go source, by path, from the Go scanner."""
    command = ["go", "-C", str(GO_LEXER), "run", "."]
    # The Go reader is a module of its own, built as such, whatever go.work is around.
    found = external(sources, command, "It needs Go, https://go.dev/dl/", {"GOWORK": "off"})
    return {s.path: convert(found[s.path], offsets(s.text, "utf-8")) for s in sources}


def scripts(sources: list[Source]) -> dict[str, Spans]:
    """Return the Spans of each TypeScript or JavaScript source, by path, from the parser."""
    install = "It needs Node.js and the gates' npm packages: scripts/gates/node-tools.sh install"
    found = external(sources, ["node", str(TS_LEXER)], install)
    return {s.path: convert(found[s.path], offsets(s.text, "utf-16-le")) for s in sources}


def astro(sources: list[Source]) -> dict[str, Spans]:
    """Return the Spans of each Astro component, by path: its TypeScript's from the parser,
    and each template line as one comment, so that a form counts anywhere there."""
    regions = {c.path: typescript_lines(lines(c.text)) for c in sources}
    parsed = scripts([replace(c, text=only(c.text, regions[c.path])) for c in sources])
    out = {}
    for c in sources:
        starts = [0, *accumulate(len(line) + 1 for line in lines(c.text))]
        keep, script = regions[c.path], parsed[c.path]
        template = [
            (starts[n - 1], starts[n - 1] + len(line))
            for n, line in enumerate(lines(c.text), 1)
            if n not in keep
        ]
        out[c.path] = Spans(script.comments + template, script.literals)
    return out


def typescript_lines(text: list[str]) -> set[int]:
    """Return the 1-based numbers of an Astro component's lines that are TypeScript."""
    found: set[int] = set()
    closing = None
    for n, line in enumerate(text, 1):
        if closing is not None and closing.match(line):
            closing = None
        elif closing is not None:
            found.add(n)
        elif n == 1 and FENCE.match(line):
            closing = FENCE
        elif SCRIPT_OPEN.match(line):
            closing = SCRIPT_CLOSE
    return found


def only(text: str, keep: set[int]) -> str:
    """Return `text` with every line whose number is not in `keep` blanked, so that its
    offsets are those of `text`."""
    return "\n".join(
        line if n in keep else " " * len(line) for n, line in enumerate(lines(text), 1)
    )


def shell(sources: list[Source]) -> dict[str, Spans]:
    """Return no spans for each shell script: no tool reads a suppression there."""
    return {source.path: Spans([], []) for source in sources}


READERS: dict[str, Callable[[list[Source]], dict[str, Spans]]] = {
    "python": python,
    "go": go,
    "typescript": scripts,
    "javascript": scripts,
    "astro": astro,
    "shell": shell,
}


def external(
    sources: list[Source], command: list[str], install: str, env: Mapping[str, str] | None = None
) -> dict[str, Spans]:
    """Return the raw spans of each of `sources`, by path, from a reader command's JSON.

    A reader that cannot start stops the gate with `install`; one that refuses a source
    stops it with the reader's own message.
    """
    if not sources:
        return {}
    request = json.dumps([{"name": s.path, "text": s.text} for s in sources])
    try:
        proc = run(command, ok=None, env=env, stdin=request)
    except ToolError as err:
        refuse(f"{err}. {install}")
    if proc.returncode != 0:
        refuse(proc.stderr.strip())
    return {
        row["name"]: Spans(
            [(a, b) for a, b in row["comments"]], [(a, b) for a, b in row["literals"]]
        )
        for row in json.loads(proc.stdout)
    }


def offsets(text: str, encoding: str) -> list[int]:
    """Return the character offset of each code unit of `text` in `encoding`, and of its end."""
    unit = 2 if encoding.startswith("utf-16") else 1
    table = []
    for index, char in enumerate(text):
        table += [index] * (len(char.encode(encoding)) // unit)
    return [*table, len(text)]


def convert(spans: Spans, table: list[int]) -> Spans:
    """Return `spans` with each code-unit offset turned into a character offset by `table`."""
    return Spans(
        [(table[a], table[b]) for a, b in spans.comments],
        [(table[a], table[b]) for a, b in spans.literals],
    )


def refuse(message: str) -> NoReturn:
    """Stop the gate with `message`."""
    sys.exit(f"inline_suppressions: {message}")
