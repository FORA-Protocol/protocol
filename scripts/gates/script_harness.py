"""Shared fixtures for the tests of shell scripts: a throwaway repository whose PATH
holds only the system tools a script uses and the stubs a test writes.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from ratchet_harness import GateRepo, ProcessTestCase

if TYPE_CHECKING:
    import subprocess


class ToolRepo(GateRepo):
    """A GateRepo whose PATH holds only the system `tools` it is given and the stubs a
    test writes, so a tool installed on the developer's machine cannot change the outcome."""

    def __init__(self, root: Path, tools: tuple[str, ...]) -> None:
        super().__init__(root)
        self.bin = root / "bin"
        self.bin.mkdir()
        for tool in tools:
            self.link(tool)

    def link(self, tool: str) -> None:
        """Put the system's `tool` on this PATH."""
        found = shutil.which(tool)
        if found is None:
            raise unittest.SkipTest(f"{tool} is not installed")
        (self.bin / tool).symlink_to(found)

    def stub(self, name: str, body: str, interpreter: str = "/bin/sh") -> None:
        """Put an executable `name` on PATH that runs `body` with `interpreter`."""
        path = self.bin / name
        path.write_text(f"#!{interpreter}\n{body}\n")
        path.chmod(0o755)

    def run_tool(
        self, tool: str, *args: str, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        """Run this PATH's `tool` with `args` from the root, with only this PATH and
        `env` added."""
        return self.run_command(
            [str(self.bin / tool), *args],
            env={"PATH": str(self.bin), "HOME": str(self.root), **(env or {})},
        )


class ToolTestCase(ProcessTestCase):
    """A test case with a fresh ToolRepo, holding the system TOOLS, in `self.repo`."""

    TOOLS: ClassVar[tuple[str, ...]] = ()

    def setUp(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        self.repo = self.make_repo(Path(tmp))

    def make_repo(self, root: Path) -> ToolRepo:
        return ToolRepo(root, self.TOOLS)
