"""A throwaway repository for testing the repository's shell scripts through their
command lines.

The self-tests of the repository scripts CI runs live in scripts/gates/, whatever
directory the script is in, because scripts/gates/run.sh discovers tests there. Such a
test copies its script by the script's path from the root: test_peer_go_step.py copies
scripts/peer-go-step.sh. A check that needs an SDK lives in that SDK's suite instead,
together with the checks that share its readers: the peer network's layout and uv-pin
checks sit beside its classifier check in sdk/python/tests/test_peer_network_addresses.py.

A test copies the scripts it runs into the repository and runs them with a PATH that
holds only the system tools its test case names in TOOLS and the stubs it writes, so a
tool installed on the developer's machine cannot change the outcome. A stub stands in
for an external tool (go, golangci-lint, uv, npm, tsc, jscpd): the tests are about what
the scripts do with its answers.
"""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from ratchet_harness import CommandTestCase, GateRepo

if TYPE_CHECKING:
    import subprocess

# The system tools on a test case's PATH unless it names others in TOOLS: the ones the
# gate scripts run. A test case whose scripts run more adds them in its own TOOLS.
SYSTEM_TOOLS = (
    "bash",
    "cat",
    "cksum",
    "cut",
    "dirname",
    "env",
    "git",
    "grep",
    "mktemp",
    "python3",
    "rm",
    "sh",
)


class ToolRepo(GateRepo):
    """A throwaway repository with the scripts under test and a PATH of its own."""

    def __init__(self, root: Path, paths: tuple[str, ...], tools: tuple[str, ...]) -> None:
        super().__init__(root)
        self.copy_paths(*paths)
        self.bin = root / "bin"
        self.bin.mkdir()
        for tool in tools:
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

    def shell(self, path: str, *args: str) -> subprocess.CompletedProcess[str]:
        """Run the copied script at `path`, from the root, with bash and this repository's
        PATH."""
        return self.run_with_path("bash", path, *args)


class ScriptTestCase(CommandTestCase):
    """A test case on a fresh ToolRepo holding the scripts COPIES names, with the system
    tools TOOLS names on its PATH."""

    COPIES: ClassVar[tuple[str, ...]] = ()
    TOOLS: ClassVar[tuple[str, ...]] = SYSTEM_TOOLS

    def setUp(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        self.repo = ToolRepo(Path(tmp), self.COPIES, self.TOOLS)
