"""A throwaway repository for testing the repository's shell scripts through their
command lines.

A test copies the scripts it runs into the repository and runs them with a PATH that
holds only the system tools in SYSTEM_TOOLS and the stubs it writes, so a tool
installed on the developer's machine cannot change the outcome. A stub stands in for
an external tool (go, golangci-lint, uv, npm, tsc, jscpd): the tests are about what
the scripts do with its answers.
"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from ratchet_harness import GateRepo

if TYPE_CHECKING:
    import subprocess

# The system tools the scripts run. Nothing else is on PATH.
SYSTEM_TOOLS = (
    "bash",
    "cat",
    "cksum",
    "cut",
    "dirname",
    "env",
    "find",
    "git",
    "grep",
    "mktemp",
    "python3",
    "rm",
    "sh",
    "sort",
    "tr",
)


class ToolRepo(GateRepo):
    """A throwaway repository with the scripts under test and a PATH of its own."""

    def __init__(self, root: Path, *paths: str) -> None:
        super().__init__(root)
        self.copy_paths(*paths)
        self.bin = root / "bin"
        self.bin.mkdir()
        for tool in SYSTEM_TOOLS:
            found = shutil.which(tool)
            if found is None:
                raise unittest.SkipTest(f"{tool} is not installed")
            (self.bin / tool).symlink_to(found)

    def stub(self, name: str, body: str) -> None:
        """Put an executable `name` on PATH that runs the sh `body`."""
        path = self.bin / name
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)

    def run_with_path(self, *argv: str) -> subprocess.CompletedProcess[str]:
        """Run `argv` from the root, its program taken from this repository's PATH."""
        return self.run_command(
            [str(self.bin / argv[0]), *argv[1:]],
            env={"PATH": str(self.bin), "HOME": str(self.root)},
        )

    def sh(self, script: str, *args: str) -> subprocess.CompletedProcess[str]:
        """Run the copied scripts/gates/`script` with bash and this repository's PATH."""
        return self.run_with_path("bash", f"scripts/gates/{script}", *args)


class ScriptTestCase(unittest.TestCase):
    """A test case on a fresh ToolRepo holding the scripts COPIES names."""

    COPIES: ClassVar[tuple[str, ...]] = ()

    def setUp(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        self.repo = ToolRepo(Path(tmp), *self.COPIES)

    def assert_exit(
        self, proc: subprocess.CompletedProcess[str], code: int, *expected: str
    ) -> None:
        """Assert that `proc` exited `code` and printed each of `expected`."""
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        for text in expected:
            self.assertIn(text, proc.stdout + proc.stderr)
