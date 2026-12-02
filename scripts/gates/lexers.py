"""Where each hand-written file's comments and code are, as its language's lexer reads them.

The inline-suppression gate counts a comment form only in a comment and a code form
only in code, so it asks each language's own lexer where those are instead of
guessing from quote characters:
- Python: the standard library's tokenize.
- Go: the standard library's go/scanner, through the command scripts/gates/gocomments.
- TypeScript and JavaScript: the TypeScript compiler's parser, through
  scripts/gates/ts-comments.mjs, with the typescript package that
  scripts/gates/package.json pins. The parser also reads a regular expression or a
  template literal, which a scanner alone cannot tell from division or a string.
- Astro: the frontmatter, and each `<script>` block whose tags stand on lines of
  their own, are TypeScript and read by the TypeScript parser. The rest of the
  component, the template and its style blocks, has no lexer here, so each of its
  lines counts as both a comment and code: a form is counted wherever it appears
  there, and a component that names one in its text builds it from parts.
- Shell: nothing; the gate reads only jscpd's markers there, on the raw lines.

`lex` returns, for each file, a Lexed: the text of each comment, one entry per line
with its 1-based line number, and the code, line by line, with every comment and
every string, template and regular expression literal replaced by spaces. Lines are
split as scope.lines splits them, so the numbers are the ratchet's.

A file a lexer refuses stops the gate with the lexer's message: every file in scope
is one the language's own tools read, so a refusal is a fault to fix, and the gate
never falls back to a guess.

The module needs only the Python standard library; the Go and TypeScript lexers need
the go command and Node.js, which the gates already require.
"""

from __future__ import annotations

import io
import json
import re
import sys
import tokenize
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, NoReturn

from scope import ToolError, lines, run

if TYPE_CHECKING:
    from collections.abc import Callable

    from scope import Source

GATES = Path(__file__).parent
# The two commands, from the repository root: the Go comment reader's module, and the
# TypeScript one's script, in scripts/gates.
GO_LEXER_DIR = "scripts/gates/gocomments"
TS_LEXER_NAME = "ts-comments.mjs"
GO_LEXER = GATES.parent.parent / GO_LEXER_DIR
TS_LEXER = GATES / TS_LEXER_NAME

# The tokens whose text is a comment or the inside of a literal, by tokenize's names;
# the f-string and t-string parts exist only in the Python versions that have them.
PYTHON_BLANKED = {"COMMENT", "STRING"} | {
    f"{prefix}STRING_{part}" for prefix in "FT" for part in ("START", "MIDDLE", "END")
}
# Astro's TypeScript: the frontmatter between its fences, and a script block between
# its tags, each on a line of its own.
FENCE = re.compile(r"^---$")
SCRIPT_OPEN = re.compile(r"^\s*<script\b[^>]*>\s*$")
SCRIPT_CLOSE = re.compile(r"^\s*</script>\s*$")


class Lexed(NamedTuple):
    """A file's comments, as (line number, text) per line, and its code, line by line."""

    comments: list[tuple[int, str]]
    code: list[str]


def lex(sources: list[Source]) -> dict[str, Lexed]:
    """Return the Lexed of each of `sources`, by path.

    A language with no reader in READERS stops the gate with a KeyError before any
    lexer runs, as scope.py's other tables do.
    """
    by_language: dict[str, list[Source]] = {}
    for source in sources:
        by_language.setdefault(source.language, []).append(source)
    readers = [(READERS[language], files) for language, files in by_language.items()]
    lexed: dict[str, Lexed] = {}
    for reader, files in readers:
        lexed |= reader(files)
    return lexed


def python(sources: list[Source]) -> dict[str, Lexed]:
    """Return the Lexed of each Python source, by path, from tokenize."""
    return {source.path: python_one(source) for source in sources}


def python_one(source: Source) -> Lexed:
    """Return the comments and code of a Python source, from tokenize."""
    code = [list(line) for line in lines(source.text)]
    comments = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(source.text).readline):
            if tokenize.tok_name[token.type] not in PYTHON_BLANKED:
                continue
            if token.type == tokenize.COMMENT:
                comments.append((token.start[0], token.string))
            blank(code, token.start, token.end)
    except (tokenize.TokenError, SyntaxError) as err:
        refuse(f"{source.path}: tokenize: {err}")
    return Lexed(comments, ["".join(chars) for chars in code])


def blank(code: list[list[str]], start: tuple[int, int], end: tuple[int, int]) -> None:
    """Replace the characters of `code` from `start` to `end` (row, column) with spaces."""
    for row in range(start[0], end[0] + 1):
        chars = code[row - 1]
        first = start[1] if row == start[0] else 0
        last = end[1] if row == end[0] else len(chars)
        chars[first:last] = " " * (last - first)


def external(sources: list[Source], command: list[str], install: str) -> dict[str, Lexed]:
    """Return the Lexed of each of `sources`, by path, from a lexer command's JSON output.

    A lexer that cannot run stops the gate with its message and `install`.
    """
    if not sources:
        return {}
    request = json.dumps([{"name": s.path, "text": s.text} for s in sources])
    # The Go reader is a module of its own, built as such, whatever go.work is around.
    try:
        proc = run(command, env={"GOWORK": "off"}, stdin=request)
    except ToolError as err:
        refuse(f"{err}\n{install}")
    return {
        row["name"]: Lexed([(c["line"], c["text"]) for c in row["comments"]], lines(row["code"]))
        for row in json.loads(proc.stdout)
    }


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
    """Return `text` with every line whose number is not in `keep` emptied."""
    return "\n".join(line if n in keep else "" for n, line in enumerate(lines(text), 1))


def go(sources: list[Source]) -> dict[str, Lexed]:
    """Return the Lexed of each Go source, by path, from the Go scanner."""
    command = ["go", "-C", str(GO_LEXER), "run", "."]
    return external(sources, command, "It needs Go, https://go.dev/dl/")


def scripts(sources: list[Source]) -> dict[str, Lexed]:
    """Return the Lexed of each TypeScript or JavaScript source, by path, from the parser."""
    install = "It needs Node.js and the gates' npm packages: scripts/gates/node-tools.sh install"
    return external(sources, ["node", str(TS_LEXER)], install)


def astro(sources: list[Source]) -> dict[str, Lexed]:
    """Return the Lexed of each Astro component, by path: its TypeScript from the parser,
    and its template and styles as raw lines."""
    regions = {c.path: typescript_lines(lines(c.text)) for c in sources}
    parsed = scripts([replace(c, text=only(c.text, regions[c.path])) for c in sources])
    out = {}
    for c in sources:
        text, keep, script = lines(c.text), regions[c.path], parsed[c.path]
        template = [(n, line) for n, line in enumerate(text, 1) if n not in keep]
        comments = sorted([(n, t) for n, t in script.comments if n in keep] + template)
        code = [script.code[n - 1] if n in keep else line for n, line in enumerate(text, 1)]
        out[c.path] = Lexed(comments, code)
    return out


def shell(sources: list[Source]) -> dict[str, Lexed]:
    """Return an empty Lexed for each shell script: no tool reads a suppression there."""
    return {source.path: Lexed([], []) for source in sources}


READERS: dict[str, Callable[[list[Source]], dict[str, Lexed]]] = {
    "python": python,
    "go": go,
    "typescript": scripts,
    "javascript": scripts,
    "astro": astro,
    "shell": shell,
}


def refuse(message: str) -> NoReturn:
    """Stop the gate with `message`."""
    sys.exit(f"inline_suppressions: {message}")
