"""Where each hand-written file's comments and code are, as its language's lexer reads them.

The inline-suppression gate counts a comment form only in a comment and a code form
only in code, so it asks each language's own lexer where those are instead of
guessing from quote characters. A reader returns spans, the start and end of each
comment and each literal it finds, in its lexer's own unit:
- Python: the standard library's tokenize, in rows and columns.
- Go: the standard library's go/scanner, through the command scripts/gates/gocomments,
  in bytes.
- TypeScript and JavaScript: the TypeScript compiler's parser, through
  scripts/gates/ts-comments.mjs, in UTF-16 code units. The parser also reads a regular
  expression or a template literal, which a scanner alone cannot tell from division
  or a string.
- Astro: the Astro compiler, through the same script, finds the frontmatter and each
  script element, and the TypeScript parser reads each of them. The rest of the
  component, the template and its styles, comes back as unread: no reader here reads
  it, and inline_suppressions.py decides what to match there.
- Shell and Make: nothing; the gate reads only jscpd's markers there, on the raw lines.

`lex` turns each reader's spans into a Lexed, in one place: the text of each comment,
one entry per line with its 1-based line number, the unread text the same way, and
the code, line by line, with every comment, literal and unread span replaced by
spaces. Lines are
split and numbered as scope.lines splits them, so the numbers are the ratchet's. A
source holding a line end scope.lines does not split at, U+2028 or U+2029, is refused
before any reader runs: a reader would count lines there that the ratchet does not.
scope.read has already read each CRLF as a newline and refused any other carriage
return, so none reaches a reader.

A source a reader refuses (it does not tokenize, scan or parse) raises ToolError with
the reader's message, `path:line:column: message`, and so does a reader that cannot
start: every file in scope is one the language's own tools read, so a refusal is a
fault to fix, and the gate never falls back to a guess.

The module needs only the Python standard library; the Go and TypeScript readers need
the go command and Node.js with the gates' npm packages, which the gates already
require.
"""

from __future__ import annotations

import bisect
import io
import json
import tokenize
from itertools import accumulate
from typing import TYPE_CHECKING, NamedTuple

from scope import GO_OWN_MODULE, ToolError, lines, run

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from scope import Source

# The two commands, from the repository root, where scope.run runs them: the Go comment
# reader's module, and the TypeScript one's script, in scripts/gates.
GO_LEXER_DIR = "scripts/gates/gocomments"
TS_LEXER_NAME = "ts-comments.mjs"
TS_LEXER = f"scripts/gates/{TS_LEXER_NAME}"

# The tokens whose text is a comment or a literal, by tokenize's names; the f-string
# and t-string parts exist only in the Python versions that have them. CI's Python,
# 3.12, is the reference: before it, an f-string is one STRING token.
PYTHON_LITERALS = {"STRING"} | {
    f"{prefix}STRING_{part}" for prefix in "FT" for part in ("START", "MIDDLE", "END")
}
# The line ends a language counts and scope.lines does not. A carriage return is not
# one of them: scope.read reads a CRLF as a newline and refuses any other carriage return.
FOREIGN_LINE_ENDS = ("\u2028", "\u2029")

Span = tuple[int, int]


class Lexed(NamedTuple):
    """A file's comments and its unread text, each as (line number, text) per line, and
    its code, line by line."""

    comments: list[tuple[int, str]]
    code: list[str]
    unread: list[tuple[int, str]]


class Spans(NamedTuple):
    """Where a source's comments, literals and unread text are, as character offsets into
    its text."""

    comments: list[Span]
    literals: list[Span]
    unread: list[Span]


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
            message = "a line ends in U+2028 or U+2029, which scope.lines keeps"
            raise ToolError(f"{source.path}: {message}")
    found: dict[str, Spans] = {}
    for reader, files in readers:
        found |= reader(files)
    return {s.path: derive(s.text, found[s.path]) for s in sources}


def line_starts(text: str) -> list[int]:
    """Return the offset of each line of `text`, as scope.lines splits it, and of its end."""
    return [0, *accumulate(len(line) + 1 for line in lines(text))]


def derive(text: str, spans: Spans) -> Lexed:
    """Return the Lexed of `text` from the spans of its comments, literals and unread text."""
    starts = line_starts(text)

    def numbered(found: list[Span]) -> list[tuple[int, str]]:
        """Return the text of `found`, one entry per line, each with its line number."""
        out: list[tuple[int, str]] = []
        for start, end in sorted(found):
            first = bisect.bisect_right(starts, start)
            out += [(first + i, part) for i, part in enumerate(text[start:end].split("\n"))]
        return out

    code = list(text)
    for start, end in spans.comments + spans.literals + spans.unread:
        code[start:end] = [c if c == "\n" else " " for c in text[start:end]]
    return Lexed(numbered(spans.comments), lines("".join(code)), numbered(spans.unread))


def python(sources: list[Source]) -> dict[str, Spans]:
    """Return the Spans of each Python source, by path, from tokenize."""
    return {source.path: python_spans(source) for source in sources}


def python_spans(source: Source) -> Spans:
    """Return the Spans of a Python source, from tokenize's rows and columns."""
    starts = line_starts(source.text)
    found = Spans([], [], [])
    try:
        for token in tokenize.generate_tokens(io.StringIO(source.text).readline):
            name = tokenize.tok_name[token.type]
            if name == "COMMENT" or name in PYTHON_LITERALS:
                (row, col), (end_row, end_col) = token.start, token.end
                span = (starts[row - 1] + col, starts[end_row - 1] + end_col)
                (found.comments if name == "COMMENT" else found.literals).append(span)
    except tokenize.TokenError as err:
        message, (row, col) = err.args
        raise ToolError(f"{source.path}:{row}:{col + 1}: {message}") from err
    except SyntaxError as err:
        raise ToolError(f"{source.path}:{err.lineno}:{err.offset}: {err.msg}") from err
    return found


def go(sources: list[Source]) -> dict[str, Spans]:
    """Return the Spans of each Go source, by path, from the Go scanner."""
    command = ["go", "-C", GO_LEXER_DIR, "run", "."]
    found = external(sources, command, "Go, https://go.dev/dl/", GO_OWN_MODULE)
    return {s.path: convert(found[s.path], offsets(s.text, "utf-8")) for s in sources}


def scripts(sources: list[Source]) -> dict[str, Spans]:
    """Return the Spans of each TypeScript, JavaScript or Astro source, by path, from their
    compilers."""
    found = external(sources, ["node", TS_LEXER], "scripts/gates/node-tools.sh install")
    return {s.path: convert(found[s.path], offsets(s.text, "utf-16-le")) for s in sources}


def no_spans(sources: list[Source]) -> dict[str, Spans]:
    """Return no spans for each shell or Make file: no tool reads a suppression there."""
    return {source.path: Spans([], [], []) for source in sources}


READERS: dict[str, Callable[[list[Source]], dict[str, Spans]]] = {
    "python": python,
    "go": go,
    "typescript": scripts,
    "javascript": scripts,
    "astro": scripts,
    "shell": no_spans,
    "make": no_spans,
}


def external(
    sources: list[Source], command: list[str], install: str, env: Mapping[str, str] | None = None
) -> dict[str, Spans]:
    """Return the raw spans of each of `sources`, by path, from a reader command's JSON.

    A reader that cannot start raises ToolError, in the gates' words for a missing tool,
    with `install`; one that refuses a source raises it with the reader's own message.
    """
    if not sources:
        return {}
    request = json.dumps(
        [{"name": s.path, "language": s.language, "text": s.text} for s in sources]
    )
    try:
        proc = run(command, ok=None, env=env, stdin=request)
    except ToolError as err:
        raise ToolError(f"{command[0]} is not installed. Install it with: {install}") from err
    if proc.returncode != 0:
        raise ToolError(proc.stderr.strip())
    return {
        row["name"]: Spans(*([(a, b) for a, b in row[key]] for key in Spans._fields))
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
    return Spans(*([(table[a], table[b]) for a, b in found] for found in spans))
