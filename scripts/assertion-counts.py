#!/usr/bin/env python3
"""Compare the assertions of every test at two git refs, per test id.

A migration of the test suites claims that no assertion was lost. This script is the
mechanism behind the claim: it reads every test file of each language at a base ref and at a
head ref, counts the assertions in each test, and prints one row per test id with the two
counts and a verdict, so the loss of a test or of an assertion in a test is listed.

Usage: scripts/assertion-counts.py [--base-ref REF] [--head-ref REF] [--language LANG ...]
                                   [--changed-only] [--check]

  --base-ref REF   the ref the tests are compared with (default fora/main)
  --head-ref REF   the ref under review (default HEAD)
  --language LANG  go, python or ts; repeatable (default: all three)
  --changed-only   leave out the rows whose verdict is `same`
  --check          exit 1 when a test lost assertions or disappeared (default: exit 0)

Output, on stdout, UTF-8, tab separated. Lines that start with `#` are the summary: one
`# <language> <verdict>=<count> ...` line per language, and the language's `total`, which
counts every assertion of every test file and harness file of the language, helpers included,
so an assertion moved out of a test into a helper shows as a loss in the row and as no loss
in the total. The other lines are rows, after the header line
`language test before after verdict base_files head_files`:

  language     go, python or ts
  test         the test id: `<directory-or-file>::<name>`. Go: the package directory and the
               Test function. Python: the module and `Class.test_name` or `test_name`. TS: the
               module and the titles of the enclosing `describe`s and of the test joined by
               ` > `, a title that is not a string literal given as its source text.
               The id `<file>::(file)` is the file's total: every assertion in the file,
               helpers included, so a count that moved from a test into a helper of its file
               shows as no loss there.
               Tests of one id in one module (a loop that defines a test per row) are one id
               whose counts add up.
  before       the assertions at the base ref (empty when the test is absent there)
  after        the assertions at the head ref (empty when the test is absent there)
  verdict      same, gained (after > before), lost (after < before), removed (absent at head),
               added (absent at base), or `<verdict>-moved` when the id changed (another module,
               class or describe) but the test's own name is unique among the tests of its side
               that matched nothing else
  base_files   the file of the test at the base ref (several, comma separated, when it has
               the same id in more than one)
  head_files   the same at the head ref

What counts as an assertion, per language (a count of calls, not of conditions):

  go      t.Error, t.Errorf, t.Fatal, t.Fatalf, t.Fail, t.FailNow; require.X and assert.X;
          a helper whose name starts with require or assert (requireGuardRefusal,
          harness.AssertX). A subtest's calls count in its top-level Test function.
  python  an `assert` statement; pytest.raises, pytest.warns and pytest.fail; a call of a
          method or function whose name starts with assert (self.assertEqual,
          assert_labels_covered); the harness's `refused(...)` matcher.
  ts      expect(...), expect.soft(...), expect.poll(...); assert(...) and assert.X(...).

A count cannot tell a weakened assertion from a kept one (`toEqual` that became
`toBeDefined`), and an assertion inside a helper a test calls is the helper's, not the test's.
The `total` line is the check for the second; a reviewer reads the first from the diff.
The Go and TypeScript scanners read source text with its comments dropped and each string
blanked (the comment scan is corpus_replay's); a TypeScript regular expression literal that
holds a quote may confuse them.
"""

from __future__ import annotations

import argparse
import ast
import importlib
import re
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

# The scanner that drops comments is the corpus-contract gate's own.
sys.path.insert(0, str(Path(__file__).resolve().parent / "gates"))
_replay = importlib.import_module("corpus_replay")

LANGUAGES = ("go", "python", "ts")
IS_TEST_FILE = {
    "go": re.compile(r"_test\.go\Z"),
    "python": re.compile(r"(?:^|/)test_[^/]*\.py\Z"),
    "ts": re.compile(r"\.test\.ts\Z"),
}


@dataclass
class Counted:
    """The tests of one id: their assertions, how many were found, and the files."""

    assertions: int = 0
    files: set[str] = field(default_factory=set)


Tests = dict[str, Counted]
# The id, within its file, of the count of every assertion in the file, helpers included.
FILE_TOTAL = "(file)"


def git(*args: str) -> str:
    """Run git and return its stdout."""
    done = subprocess.run(["git", *args], check=True, capture_output=True, text=True)
    return done.stdout


def files_at(ref: str, language: str) -> dict[str, str]:
    """Return path -> text of each file of `language`'s test trees at `ref`."""
    listing = git("ls-tree", "-r", "--format=%(objectname) %(path)", ref, "--", *_roots(language))
    wanted = re.compile(_tree_pattern(language))
    pairs = [line.split(" ", 1) for line in listing.splitlines()]
    entries = [(oid, path) for oid, path in pairs if wanted.search(path)]
    texts = blobs([oid for oid, _ in entries])
    return {path: text for (_, path), text in zip(entries, texts, strict=True)}


def blobs(object_ids: list[str]) -> list[str]:
    """Return the text of each git object, read in one `git cat-file --batch` run."""
    request = "".join(f"{oid}\n" for oid in object_ids).encode()
    out = subprocess.run(
        ["git", "cat-file", "--batch"], input=request, check=True, capture_output=True
    ).stdout
    texts: list[str] = []
    at = 0
    for _ in object_ids:
        header_end = out.index(b"\n", at)
        size = int(out[at:header_end].split()[2])
        texts.append(out[header_end + 1 : header_end + 1 + size].decode("utf-8", "replace"))
        at = header_end + 1 + size + 1
    return texts


def _roots(language: str) -> list[str]:
    return {"go": ["sdk/go"], "python": ["sdk/python/tests"], "ts": ["sdk/ts/tests"]}[language]


def _tree_pattern(language: str) -> str:
    return {"go": r"_test\.go\Z|/internal/harness/.*\.go\Z", "python": r"\.py\Z", "ts": r"\.ts\Z"}[
        language
    ]


# ---------------------------------------------------------------- source scanning ----------


def mask(text: str) -> str:
    """Return C-family `text` with each comment and the inside of each string replaced by spaces
    (newlines kept, so offsets hold), so that a scan sees code only."""

    def blank(m: re.Match[str]) -> str:
        string = str(m.group(1)) if m.group(1) else ""
        if not string:
            return re.sub(r"[^\n]", " ", m.group(0))
        return string[0] + re.sub(r"[^\n]", " ", string[1:-1]) + string[-1]

    masked: str = _replay._C_TOKEN.sub(blank, text)
    return masked


def close_of(masked: str, open_at: int) -> int:
    """Return the index of the bracket that closes the one at `open_at` in masked text."""
    depth = 0
    for i in range(open_at, len(masked)):
        if masked[i] in "({[":
            depth += 1
        elif masked[i] in ")}]":
            depth -= 1
            if depth == 0:
                return i
    return len(masked) - 1


def count(masked: str, patterns: tuple[re.Pattern[str], ...]) -> int:
    """Return how many times the patterns match in `masked`."""
    return sum(len(p.findall(masked)) for p in patterns)


def add(tests: Tests, test_id: str, assertions: int, path: str) -> None:
    """Record `assertions` for `test_id`, adding to what an earlier test of the id had."""
    entry = tests.setdefault(test_id, Counted())
    entry.assertions += assertions
    entry.files.add(path)


# ---------------------------------------------------------------- Go -----------------------

GO_FUNC = re.compile(r"^func (?:\([^)]*\) )?(Test\w*)\(", re.MULTILINE)
GO_ASSERTIONS = (
    re.compile(r"\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\("),
    re.compile(r"\b(?:require|assert)\.\w+\("),
    re.compile(r"\b(?:\w+\.)?(?:[Rr]equire|[Aa]ssert)[A-Z]\w*\("),
)


def go_tests(files: dict[str, str]) -> tuple[Tests, int]:
    """Return the Test functions of the `_test.go` files, and the total of every file."""
    tests: Tests = {}
    total = 0
    for path, text in files.items():
        masked = mask(text)
        in_file = count(masked, GO_ASSERTIONS)
        total += in_file
        if not IS_TEST_FILE["go"].search(path):
            continue
        add(tests, f"{path}::{FILE_TOTAL}", in_file, path)
        for m in GO_FUNC.finditer(masked):
            body = masked[m.end() : close_of(masked, masked.index("{", m.end()))]
            add(tests, f"{path.rsplit('/', 1)[0]}::{m.group(1)}", count(body, GO_ASSERTIONS), path)
    return tests, total


# ---------------------------------------------------------------- Python -------------------

PY_CALLS = {"pytest.raises", "pytest.warns", "pytest.fail", "raises", "refused"}


def _callee(node: ast.Call) -> str:
    """The dotted name of what a call calls: `pytest.raises`, `self.assertEqual`, `f`."""
    parts: list[str] = []
    cur: ast.expr = node.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def py_assertions(tree: ast.AST) -> int:
    """Return the assertions under `tree`: asserts, raises-style calls and assert helpers."""
    found = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            found += 1
        elif isinstance(node, ast.Call):
            name = _callee(node)
            found += name in PY_CALLS or name.rsplit(".", 1)[-1].startswith("assert")
    return found


def _py_functions(tree: ast.Module) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """The test functions of a module, with `Class.` before a method's name."""
    found: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for node in tree.body:
        scope: list[tuple[str, ast.stmt]] = [("", node)]
        if isinstance(node, ast.ClassDef):
            scope = [(f"{node.name}.", member) for member in node.body]
        for prefix, member in scope:
            if isinstance(
                member, ast.FunctionDef | ast.AsyncFunctionDef
            ) and member.name.startswith("test"):
                found.append((prefix + member.name, member))
    return found


def python_tests(files: dict[str, str]) -> tuple[Tests, int]:
    """Return the test functions of the `test_*.py` modules, and the total of every file."""
    tests: Tests = {}
    total = 0
    for path, text in files.items():
        tree = ast.parse(text)
        in_file = py_assertions(tree)
        total += in_file
        if not IS_TEST_FILE["python"].search(path):
            continue
        add(tests, f"{path}::{FILE_TOTAL}", in_file, path)
        for name, function in _py_functions(tree):
            add(tests, f"{path}::{name}", py_assertions(function), path)
    return tests, total


# ---------------------------------------------------------------- TypeScript ---------------

TS_CALL = re.compile(r"\b(describe|test|it)(?:\.\w+)*\(")
TS_ASSERTIONS = (
    re.compile(r"\bexpect(?:\.soft|\.poll)?\("),
    re.compile(r"\bassert(?:\.\w+)?\("),
)


@dataclass
class TsCall:
    """A `describe`, `test` or `it` call: its kind, title, and the span of its arguments."""

    kind: str
    title: str
    start: int
    end: int


def _first_argument(text: str, masked: str, open_at: int, close_at: int) -> str:
    """The source text of the first argument of the call whose parentheses are given."""
    depth, end = 0, close_at
    for i in range(open_at + 1, close_at):
        if masked[i] in "({[":
            depth += 1
        elif masked[i] in ")}]":
            depth -= 1
        elif masked[i] == "," and depth == 0:
            end = i
            break
    return text[open_at + 1 : end].strip().strip("'\"`")


def ts_calls(text: str, masked: str) -> list[TsCall]:
    """Return the describe, test and it calls of a module, in order."""
    calls: list[TsCall] = []
    for m in TS_CALL.finditer(masked):
        open_at = m.end() - 1
        close_at = close_of(masked, open_at)
        while masked[close_at + 1 : close_at + 2] == "(":  # test.for(rows)("title", fn)
            open_at = close_at + 1
            close_at = close_of(masked, open_at)
        title = _first_argument(text, masked, open_at, close_at)
        calls.append(TsCall(m.group(1), title, m.start(), close_at))
    return calls


def typescript_tests(files: dict[str, str]) -> tuple[Tests, int]:
    """Return the tests of the `*.test.ts` modules, and the total of every file."""
    tests: Tests = {}
    total = 0
    for path, text in files.items():
        masked = mask(text)
        in_file = count(masked, TS_ASSERTIONS)
        total += in_file
        if not IS_TEST_FILE["ts"].search(path):
            continue
        add(tests, f"{path}::{FILE_TOTAL}", in_file, path)
        calls = ts_calls(text, masked)
        for call in calls:
            if call.kind == "describe":
                continue
            titles = [c.title for c in calls if c.kind == "describe" and _encloses(c, call)]
            body = masked[call.start : call.end]
            add(
                tests,
                f"{path}::{' > '.join([*titles, call.title])}",
                count(body, TS_ASSERTIONS),
                path,
            )
    return tests, total


def _encloses(outer: TsCall, inner: TsCall) -> bool:
    return outer.start < inner.start and inner.end <= outer.end


# ---------------------------------------------------------------- comparison ----------------

INTERPOLATION = re.compile(r"\$\{[^}]*\}|\$[\w.]+|%[sj]")
SCANNERS = {"go": go_tests, "python": python_tests, "ts": typescript_tests}


@dataclass(frozen=True)
class Row:
    """One row of the output."""

    language: str
    test: str
    before: int | None
    after: int | None
    verdict: str
    base_files: str
    head_files: str

    def line(self) -> str:
        """The tab-separated line of the row."""
        cells = ("" if v is None else str(v) for v in (self.before, self.after))
        return "\t".join(
            [self.language, self.test, *cells, self.verdict, self.base_files, self.head_files]
        )


def verdict_of(before: int | None, after: int | None) -> str:
    """Return the verdict for the two counts."""
    if before is None:
        return "added"
    if after is None:
        return "removed"
    if after < before:
        return "lost"
    return "gained" if after > before else "same"


def _bare(test_id: str, language: str) -> str:
    """The name of a test without its module and without the describe titles or class that
    enclose it, which a move or a rename of a group changes, and with each interpolation of
    a title (`${row.name}`, `$name`, `%s`) as one `$`, since a loop's variable is renamed."""
    name = test_id.split("::", 1)[1]
    if language == "ts":
        name = name.rsplit(" > ", 1)[-1]
    elif language == "python":
        name = name.rsplit(".", 1)[-1]
    return INTERPOLATION.sub("$", name)


def _unique_by_bare(ids: list[str], language: str) -> dict[str, str]:
    """Map the bare name of each id in `ids` that no other id shares to its id."""
    groups: dict[str, list[str]] = defaultdict(list)
    for test_id in ids:
        groups[_bare(test_id, language)].append(test_id)
    return {bare: members[0] for bare, members in groups.items() if len(members) == 1}


def pair(base: Tests, head: Tests, language: str) -> list[tuple[str, str | None, str | None, str]]:
    """Pair the ids of two refs: (name, base id, head id, suffix), moves matched by name."""
    pairs: list[tuple[str, str | None, str | None, str]] = [
        (i, i, i, "") for i in base if i in head
    ]
    lone_base = _unique_by_bare([i for i in base if i not in head], language)
    lone_head = _unique_by_bare([i for i in head if i not in base], language)
    moved = lone_base.keys() & lone_head.keys()
    pairs += [(lone_head[b], lone_base[b], lone_head[b], "-moved") for b in sorted(moved)]
    used_base = {p[1] for p in pairs}
    used_head = {p[2] for p in pairs}
    pairs += [(i, i, None, "") for i in base if i not in used_base]
    pairs += [(i, None, i, "") for i in head if i not in used_head]
    return pairs


def rows_for(language: str, base: Tests, head: Tests) -> list[Row]:
    """Return the rows of one language, in test-id order."""
    rows = []
    for name, base_id, head_id, suffix in pair(base, head, language):
        before = base[base_id].assertions if base_id else None
        after = head[head_id].assertions if head_id else None
        rows.append(
            Row(
                language,
                name,
                before,
                after,
                verdict_of(before, after) + suffix,
                ",".join(sorted(base[base_id].files)) if base_id else "",
                ",".join(sorted(head[head_id].files)) if head_id else "",
            )
        )
    return sorted(rows, key=lambda r: r.test)


def summary(language: str, rows: list[Row], totals: tuple[int, int]) -> str:
    """The `# language ...` line: a count per verdict of the tests, then of the files
    (`files:`), and the total assertions."""
    counts: dict[str, int] = defaultdict(int)
    file_counts: dict[str, int] = defaultdict(int)
    for row in rows:
        (file_counts if row.test.endswith(f"::{FILE_TOTAL}") else counts)[row.verdict] += 1
    kinds = " ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    files = " ".join(f"{k}={v}" for k, v in sorted(file_counts.items()))
    return f"# {language} {kinds} files: {files} total={totals[0]}->{totals[1]}"


def bad(row: Row) -> bool:
    """Whether the row is a test that lost assertions or disappeared."""
    return row.verdict.split("-")[0] in {"lost", "removed"}


def main(argv: list[str]) -> int:
    """Print the summary and the rows; return 1 under --check when a test lost something."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0] if __doc__ else "")
    parser.add_argument("--base-ref", default="fora/main")
    parser.add_argument("--head-ref", default="HEAD")
    parser.add_argument("--language", action="append", choices=LANGUAGES)
    parser.add_argument("--changed-only", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    summaries: list[str] = []
    rows: list[Row] = []
    for language in args.language or LANGUAGES:
        base, base_total = SCANNERS[language](files_at(args.base_ref, language))
        head, head_total = SCANNERS[language](files_at(args.head_ref, language))
        found = rows_for(language, base, head)
        summaries.append(summary(language, found, (base_total, head_total)))
        rows += [r for r in found if not (args.changed_only and r.verdict == "same")]
    print(f"# base {args.base_ref} head {args.head_ref}")
    print("\n".join(summaries))
    print("language\ttest\tbefore\tafter\tverdict\tbase_files\thead_files")
    print("\n".join(r.line() for r in rows))
    return 1 if args.check and any(bad(r) for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
