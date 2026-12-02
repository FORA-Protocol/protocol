"""Shared fixtures for the inline-suppression gate's tests: the planted forms of each
language, a throwaway repository that holds the gate's comment readers, and a test case
that runs the scanner through its command line and reads its rows.

The markers are assembled from parts, so this file holds no suppression of its own.
"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from lexers import GO_LEXER_DIR, TS_LEXER_NAME
from ratchet_harness import GATES, GateRepo
from scope import GATES as LANGUAGE_GATES
from scope import lines

SLASHES = "/" * 2
HASH = "#"
TS = "@ts-"
NOLINT = f"{SLASHES}nolint:errcheck"
NOSEC = f"{SLASHES} {HASH}nosec G104"
NOQA = f"{HASH} noqa: S101"
TYPE_IGNORE = f"{HASH} type: ignore[arg-type]"
BIOME_IGNORE = f"{SLASHES} biome-ignore lint/style/noNonNullAssertion: reason"
TS_IGNORE = f"{SLASHES} {TS}ignore"
TS_EXPECT = f"{SLASHES} {TS}expect-error"
TS_NOCHECK = f"{SLASHES} {TS}nocheck"
ESLINT = "/* eslint-disable no-console */"
CAST = "const x = y as " + "unknown as Z;"
NO_TYPE_CHECK = "no_type_" + "check"
JSCPD = "jscpd:" + "ignore-"
# jscpd's markers in each place jscpd honors one, and in a string, where it does not,
# but which the scanner cannot tell from a comment that quotes one.
JSCPD_FORMS = [
    f"{SLASHES} {JSCPD}start",
    f"{HASH} {JSCPD}end",
    f"/* {JSCPD}start */",
    f"{HASH} `{JSCPD}end`",
    f'{HASH} see "{JSCPD}start"',
    f"{HASH} {JSCPD}starting x{JSCPD}end",
    f'x = "{JSCPD}start"',
]


def languages_read_by(gate: str) -> set[str]:
    """Return the languages whose gates in scope.py include `gate`."""
    return {language for language, gates in LANGUAGE_GATES.items() if gate in gates}


# Each form a gated tool reads, with the kind the scanner reports it as.
GO_FORMS = [
    (f"\tg() {NOLINT}", "nolint"),
    (f"\tg() {SLASHES} /nolint:errcheck", "nolint"),
    (f"{SLASHES}lint:ignore U1000 reason", "lint-ignore"),
    (f"{SLASHES}lint:file-ignore U1000 reason", "lint-file-ignore"),
    (f"{SLASHES}revive:disable-next-line:argument-limit", "revive-disable"),
    (f"\tg() {SLASHES} revive:disable-line:argument-limit", "revive-disable"),
    (f"{SLASHES}gocognit:ignore", "gocognit-ignore"),
    (f"{SLASHES}gocyclo: ignore", "gocyclo-ignore"),
    (f"\tg() {SLASHES}gosec:disable G104", "gosec-disable"),
    (f"\tg() {NOSEC}", "nosec"),
    (f"\tg() /* {HASH}nosec */", "nosec"),
]
PYTHON_FORMS = [
    (f"x = 1  {NOQA}", "noqa"),
    (f"x = 1  {HASH} NOQA", "noqa"),
    (f"x = 1  {HASH}noqa:E501", "noqa"),
    (f"{HASH} ruff: noqa", "file-noqa"),
    (f"{HASH} ruff: noqa: F401", "file-noqa"),
    (f"{HASH} flake8: noqa", "file-noqa"),
    (f"x = 1  {HASH}ruff:ignore[E501]", "ruff-ignore"),
    (f"{HASH} ruff: file-ignore[F401]", "ruff-file-ignore"),
    (f"{HASH} ruff: disable[E501]", "ruff-disable"),
    (f"import os  {HASH} isort: skip", "isort-skip"),
    (f"import os  {HASH} keep isort: skip", "isort-skip"),
    (f"{HASH} isort: skip_file", "isort-skip"),
    (f"{HASH} ruff: isort: skip_file", "isort-skip"),
    (f"{HASH} isort: off", "isort-skip"),
    (f"{HASH} fmt: off", "fmt-off"),
    (f"x = [1,2]  {HASH} fmt: skip", "fmt-off"),
    (f"{HASH} yapf: disable", "yapf-disable"),
    (f"x = [1,2]  {HASH} yapf: disable", "yapf-disable"),
    (f"y = f(x)  {TYPE_IGNORE}", "type-ignore"),
    (f"y = f(x)  {HASH}type:ignore", "type-ignore"),
    (f"{HASH} mypy: ignore-errors", "mypy-config"),
    (f"{HASH} mypy: disable-error-code=arg-type", "mypy-config"),
    (f"@{NO_TYPE_CHECK}", "no-type-check"),
    (f"@typing.{NO_TYPE_CHECK}", "no-type-check"),
    (f"@t.{NO_TYPE_CHECK}", "no-type-check"),
    (f"from typing import {NO_TYPE_CHECK} as skip_types", "no-type-check"),
    (f"    {NO_TYPE_CHECK},", "no-type-check"),
]
TS_FORMS = [
    (BIOME_IGNORE, "biome-ignore"),
    ("/*\n biome-ignore lint/style/noNonNullAssertion: reason */", "biome-ignore"),
    (TS_IGNORE, "ts-ignore"),
    (f"/** {TS}ignore */", "ts-ignore"),
    (f"/* {TS}ignore */", "ts-ignore"),
    (f"/*\n {TS}ignore */", "ts-ignore"),
    (f"/*\n / {TS}ignore */", "ts-ignore"),
    (f"/**\n * {TS}expect-error reason */", "ts-expect-error"),
    (TS_EXPECT, "ts-expect-error"),
    (f"f(); {TS_EXPECT}", "ts-expect-error"),
    (TS_NOCHECK, "ts-nocheck"),
    (f"{SLASHES} {TS.upper()}NOCHECK", "ts-nocheck"),
    (ESLINT, "eslint-disable"),
    (CAST, "as-unknown-as"),
    ("const x = (y as " + "unknown) as Z;", "as-unknown-as"),
    ("const x = <Z>(<" + "unknown>y);", "unknown-assertion"),
    ("const x = <Z><" + "unknown>y;", "unknown-assertion"),
]
# An Astro component: the TypeScript forms in its frontmatter, the TypeScript parser
# reads, one in a script block, and in the template the comment forms and the HTML
# comment form biome reads there.
FENCE = "---"
ASTRO_FORMS = [
    (f"{FENCE}\n{TS_FORMS[0][0]}", TS_FORMS[0][1]),
    *TS_FORMS[1:],
    (f"{FENCE}\n<script>\n{TS_IGNORE}", "ts-ignore"),
    ("</script>\n{/* biome-ignore lint/a11y/useAltText: reason */}", "biome-ignore"),
    ("<!-- biome-ignore lint/a11y/useAltText: reason -->", "biome-ignore"),
    ("<!--biome-ignore-all format: reason-->", "biome-ignore"),
]


def add_comment_readers(repo: GateRepo) -> None:
    """Copy into `repo` the Go and TypeScript comment readers inline_suppressions.py runs
    and the manifest and lock that pin the TypeScript parser, and link this checkout's npm
    packages of the gates, which hold it."""
    repo.copy_paths(f"{GO_LEXER_DIR}/main.go", f"{GO_LEXER_DIR}/go.mod")
    repo.copy(
        TS_LEXER_NAME,
        "package.json",
        "package-lock.json",
        "node-tools.sh",
        "tool-helper.sh",
        "npm_installed.py",
    )
    modules = "scripts/gates/node_modules"
    (repo.root / modules).symlink_to(GATES / "node_modules")
    with (repo.root / ".gitignore").open("a") as ignore:
        ignore.write(f"/{modules}\n")


def counted(text: str) -> str:
    """Return the line of a planted form the scanner reports: its last line. A form of
    several lines puts the suppression in the context its earlier lines open."""
    return text.rpartition("\n")[2]


class SuppressionsTestCase(unittest.TestCase):
    """A test case with a throwaway repository that holds the gate's comment readers."""

    def setUp(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        self.repo = GateRepo(Path(tmp))
        add_comment_readers(self.repo)

    def rows(self) -> list[tuple[str, str, str]]:
        proc = self.repo.script("inline_suppressions.py")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = []
        for line in proc.stdout.splitlines():
            path, at, kind, size, message = line.split("\t", 4)
            self.assertEqual((size, message), ("-", "inline suppression"))
            text = lines((self.repo.root / path).read_text())[int(at) - 1]
            rows.append((path, kind, text.strip()))
        return rows

    def plant(self, path: str, forms: list[tuple[str, str]]) -> None:
        """Write `path` with the text of each planted (text, kind) form, each on lines of its
        own."""
        self.repo.write(path, "".join(text + "\n" for text, _ in forms))

    def assert_files(self, files: dict[str, list[tuple[str, str]]]) -> None:
        """Plant the forms of each file of `files`, and assert that the scanner reports each
        form, with its kind, in path and line order."""
        for path, forms in files.items():
            self.plant(path, forms)
        expected = [
            (path, kind, counted(text).strip())
            for path, forms in sorted(files.items())
            for text, kind in forms
        ]
        self.assertEqual(self.rows(), expected)

    def refusal(self) -> str:
        """Run the scanner, assert that it stops with an error, and return its message."""
        proc = self.repo.script("inline_suppressions.py")
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertEqual(proc.stdout, "")
        return proc.stderr
