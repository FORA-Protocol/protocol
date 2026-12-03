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

from api_diff import GOAPI, SDK_TSCONFIG
from lexers import GO_LEXER_DIR, TS_LEXER_NAME
from ratchet_harness import GATES
from scope import tracked
from scope_coverage import go_files
from toolfiles import declared, tool_args, words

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


class ApiGateToolFilesTest(TypeGateToolFilesTest):
    """gate-api-ts.sh passes the SDK's tsconfig, which the configs api_diff.py writes for
    tsc and API Extractor extend, and every file it extends."""

    gate = "gate-api-ts.sh"
    project_count = 1

    def projects(self) -> list[str]:
        return [SDK_TSCONFIG]


if __name__ == "__main__":
    unittest.main()
