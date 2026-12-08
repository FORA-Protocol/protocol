"""Tests that the gates that run tsc pass, as tool files, every tsconfig that decides
what tsc reports.

They read the repository's own gate-ts-types.sh and gate-api-ts.sh and the tsconfig
files they run tsc over.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import os
import re
import unittest
from typing import TYPE_CHECKING

from api_diff import GOAPI, SDK_TSCONFIG
from lexers import GO_LEXER_DIR, TS_LEXER_NAME
from ratchet_harness import GATES, ProcessTestCase
from scope import tracked
from scope_coverage import go_files, golangci_build_tags, golangci_exclusions, golangci_list
from toolfiles import declared, tool_args, words

if TYPE_CHECKING:
    from pathlib import Path

# A tsconfig's `extends`: one path, or a list of them.
EXTENDS = re.compile(r'"extends"\s*:\s*(\[[^\]]*\]|"[^"]*")')


class TypeGateToolFilesTest(unittest.TestCase):
    """gate-ts-types.sh passes, as tool files, every tsconfig that decides what tsc reports."""

    gate = "gate-ts-types.sh"
    project_count = 5

    def setUp(self) -> None:
        self.root = GATES.parent.parent
        self.text = (GATES / self.gate).read_text()
        self.tools = declared(self.text).tool_files

    def projects(self) -> list[str]:
        """The projects the gate runs tsc-projects.sh over: its arguments after TSC."""
        return tool_args(self.text, "scripts/gates/tsc-projects.sh")[1:]

    def extended(self, project: str) -> list[str]:
        """The files `project` extends, from the repository root.

        A package's config (`astro/tsconfigs/strict`) is named by the pin of the
        package in the lockfile beside the project, the tool file that decides it.
        """
        text = "".join(
            line
            for line in (self.root / project).read_text().splitlines(keepends=True)
            if not line.lstrip().startswith("//")
        )
        found = EXTENDS.search(text)
        targets = re.findall(r'"([^"]*)"', found[1]) if found else []
        base = (self.root / project).parent
        out = []
        for t in targets:
            if t.startswith("."):
                out.append(os.path.relpath((base / t).resolve(), self.root.resolve()))
            else:
                lock = os.path.relpath(base / "package-lock.json", self.root)
                out.append(f"{lock}#packages.node_modules/{t.split('/', 1)[0]}")
        return out

    def test_each_project_is_a_tool_file(self) -> None:
        projects = self.projects()
        self.assertEqual(len(projects), self.project_count, projects)
        self.assertEqual(set(projects) - self.tools, set())

    def test_each_file_a_project_extends_is_a_tool_file(self) -> None:
        pending, seen = list(self.projects()), set()
        while pending:
            project = pending.pop()
            for target in self.extended(project):
                with self.subTest(project=project, extends=target):
                    self.assertIn(target, self.tools)
                if target not in seen:
                    seen.add(target)
                    if "#" not in target:
                        pending.append(target)
        self.assertIn("tsconfig.strict.json", seen)


class GoApiGateToolFilesTest(unittest.TestCase):
    """gate-api-go.sh passes every file of the goapi module, which is the gate's tool."""

    def test_the_gate_runs_the_ratchet_step_without_the_golangci_lint_check(self) -> None:
        ws = words((GATES / "gate-api-go.sh").read_text())
        self.assertEqual(ws[ws.index("scripts/gates/go-tools.sh") + 1], "ratchet-api")

    def test_each_tracked_file_of_goapi_is_a_tool_file(self) -> None:
        tools = declared((GATES / "gate-api-go.sh").read_text()).tool_files
        module = tracked(f"{GOAPI}/")
        self.assertTrue(module)
        self.assertEqual(set(module) - tools, set())


class GoLintModulesTest(unittest.TestCase):
    """The scope gate counts a Go module's files as linted only when the lint gate runs
    golangci-lint in that module."""

    def test_the_lint_gate_reads_each_module_of_the_gates(self) -> None:
        linted = go_files()["go-lint"]
        for module in (GOAPI, GO_LEXER_DIR):
            files = set(tracked(f"{module}/*.go"))
            self.assertTrue(files, module)
            self.assertTrue(files <= linted, module)


class InlineSuppressionGateToolFilesTest(unittest.TestCase):
    """gate-inline-suppressions.sh passes the scanner, its comment readers and the pin of
    each package the TypeScript reader imports."""

    def test_each_file_of_the_comment_readers_is_a_tool_file(self) -> None:
        tools = declared((GATES / "gate-inline-suppressions.sh").read_text()).tool_files
        readers = {
            *tracked(f"{GO_LEXER_DIR}/"),
            *(f"scripts/gates/{name}" for name in ("lexers.py", TS_LEXER_NAME)),
        }
        self.assertEqual(readers - tools, set())
        reader = (GATES / TS_LEXER_NAME).read_text()
        imported = set(re.findall(r'^import .* from "([^":]+)";$', reader, re.MULTILINE))
        self.assertTrue(imported)
        pins = {
            f"scripts/gates/{manifest}#{key}{name}"
            for name in imported
            for manifest, key in (
                ("package.json", "devDependencies."),
                ("package-lock.json", "packages.node_modules/"),
            )
        }
        self.assertEqual(pins - tools, set())


class GolangciListTest(ProcessTestCase):
    """The scope gate lists Go files under the build tags golangci-lint is given, minus
    its exclusion paths, both read by one reader of .golangci.yml's lists. The reader
    exits on any other form of the key it is asked for, naming the line, instead of
    returning a list that is wrong."""

    def config(self, text: str) -> Path:
        path = self.tempdir() / ".golangci.yml"
        path.write_text(text)
        return path

    def test_the_tags_under_run_are_read(self) -> None:
        path = self.config(
            'version: "2"\nrun:\n  timeout: 15m\n  build-tags:\n    - peernet\n    - "other"\n'
        )
        self.assertEqual(golangci_build_tags(path), ["peernet", "other"])

    def test_a_list_elsewhere_is_not_a_tag(self) -> None:
        path = self.config(
            "run:\n  tests: true\nlinters:\n  build-tags:\n    - nope\n  enable:\n    - errcheck\n"
        )
        self.assertEqual(golangci_build_tags(path), [])

    def test_the_list_ends_at_the_next_key(self) -> None:
        path = self.config(
            "run:\n  build-tags:\n    - peernet\n  tests: true\n  other:\n    - nope\n"
        )
        self.assertEqual(golangci_build_tags(path), ["peernet"])

    def test_an_alias_reads_the_list_anchored_before_it(self) -> None:
        path = self.config(
            "linters:\n  exclusions:\n    paths: &gen\n      - '^gen/'\n      - '\\.pb\\.go$'\n"
            "formatters:\n  exclusions:\n    paths: *gen\n"
        )
        found = {k: [p.pattern for p in v] for k, v in golangci_exclusions(path).items()}
        want = ["^gen/", r"\.pb\.go$"]
        self.assertEqual(found, {"linters": want, "formatters": want})

    def test_each_form_it_cannot_read_exits_with_its_line(self) -> None:
        refused = {
            "a flow list": ("run:\n  build-tags: [peernet]\n", 2, "is not a block list"),
            "a scalar": ("run:\n  build-tags: peernet\n", 2, "is not a block list"),
            "a comment after an item": (
                "run:\n  build-tags:\n    - peernet  # why\n",
                3,
                "the list item `- peernet  # why`",
            ),
            "an escape in double quotes": (
                'run:\n  build-tags:\n    - "a\\tb"\n',
                3,
                "the list item",
            ),
            "a mapping item": ("run:\n  build-tags:\n    - name: peernet\n", 3, "the list item"),
            "a nested item": ("run:\n  build-tags:\n    - - peernet\n", 3, "the list item"),
            "a continued item": (
                "run:\n  build-tags:\n    - peer\n      net\n",
                4,
                "the list item",
            ),
            "an alias of no anchor": ("run:\n  build-tags: *tags\n", 2, "aliases no list"),
            "no items": ("run:\n  build-tags:\n  tests: true\n", 2, "has no list items"),
            "the key twice": (
                "run:\n  build-tags:\n    - a\n  build-tags:\n    - b\n",
                4,
                "is written twice",
            ),
        }
        for form, (text, line, reason) in refused.items():
            with self.subTest(form):
                with self.assertRaises(SystemExit) as raised:
                    golangci_list("run", "build-tags", self.config(text))
                self.assertIn(f".golangci.yml:{line}: ", str(raised.exception))
                self.assertIn(reason, str(raised.exception))


class ApiGateToolFilesTest(TypeGateToolFilesTest):
    """gate-api-ts.sh passes the SDK's tsconfig, which the configs api_diff.py writes for
    tsc and API Extractor extend, and every file it extends."""

    gate = "gate-api-ts.sh"
    project_count = 1

    def projects(self) -> list[str]:
        return [SDK_TSCONFIG]


if __name__ == "__main__":
    unittest.main()
