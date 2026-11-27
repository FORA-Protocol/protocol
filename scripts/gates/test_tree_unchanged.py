"""Tests for scripts/check-tree-unchanged.sh, which fails a command that changes the tree.

Each test copies the script into a throwaway git repository, on a PATH that holds
only the system tools the script and the planted commands use, and runs a command
through it. The last test plants a Go test that rewrites its own corpus, the shape
the script exists to refuse in scripts/ci-local.sh.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from ratchet_harness import ProcessTestCase
from script_harness import ToolRepo

if TYPE_CHECKING:
    import subprocess

SCRIPT = Path(__file__).resolve().parents[1] / "check-tree-unchanged.sh"
TOOLS = ("bash", "cat", "comm", "dirname", "git", "go", "sh", "sort", "xargs")
CHANGED = "changed the working tree"

# A Go test that rewrites its committed corpus before it compares, through an API
# no name-based rule lists. It passes, and only the tree shows what it did.
REWRITING_TEST = """package p

import (
\t"os"
\t"testing"
)

func TestRewritesItsCorpus(t *testing.T) {
\tr, err := os.OpenRoot("testdata")
\tif err != nil {
\t\tt.Fatal(err)
\t}
\tdefer r.Close()
\tif err := r.WriteFile("c.json", []byte("{}\\n"), 0o644); err != nil {
\t\tt.Fatal(err)
\t}
}
"""


class TreeUnchangedTest(ProcessTestCase):
    def setUp(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        self.repo = ToolRepo(Path(tmp), TOOLS)
        shutil.copy2(SCRIPT, self.repo.root / "scripts" / "check-tree-unchanged.sh")
        self.repo.write(".gitignore", "__pycache__/\nbin/\n*.got\n")
        self.repo.write("tracked.txt", "committed\n")
        self.repo.commit("base")

    def run_script(self, *command: str) -> subprocess.CompletedProcess[str]:
        return self.repo.run_tool("bash", "scripts/check-tree-unchanged.sh", *command)

    def test_a_command_that_changes_nothing_passes_with_its_own_status(self) -> None:
        self.assert_exit(self.run_script("sh", "-c", "true"), 0)
        self.assert_exit(self.run_script("sh", "-c", "exit 3"), 3)

    def test_a_changed_tracked_file_fails_and_is_named(self) -> None:
        proc = self.run_script("sh", "-c", "echo rewritten > tracked.txt")
        self.assert_exit(proc, 1, CHANGED, " M tracked.txt")

    def test_a_new_file_git_does_not_ignore_fails_and_is_named(self) -> None:
        proc = self.run_script("sh", "-c", "echo new > new.txt")
        self.assert_exit(proc, 1, CHANGED, "?? new.txt")

    def test_a_rendering_git_ignores_passes(self) -> None:
        self.assert_exit(self.run_script("sh", "-c", "echo rendering > tracked.txt.got"), 0)

    def test_an_edit_made_before_the_run_does_not_count(self) -> None:
        self.repo.write("tracked.txt", "edited by hand\n", stage=False)
        self.assert_exit(self.run_script("sh", "-c", "true"), 0)

    def test_an_edited_file_that_changes_again_fails(self) -> None:
        self.repo.write("tracked.txt", "edited by hand\n", stage=False)
        proc = self.run_script("sh", "-c", "echo again >> tracked.txt")
        self.assert_exit(proc, 1, CHANGED, "changed again")

    def test_a_go_test_that_rewrites_its_corpus_fails(self) -> None:
        self.repo.write("go.mod", "module example.test/p\n\ngo 1.26\n")
        self.repo.write("testdata/c.json", '{"committed": true}\n')
        self.repo.write("p_test.go", REWRITING_TEST)
        self.repo.commit("a test that rewrites its corpus")
        cache = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, cache)
        proc = self.repo.run_command(
            ["bash", "scripts/check-tree-unchanged.sh", "go", "test", "./..."],
            env={
                "PATH": str(self.repo.bin),
                "HOME": str(cache),
                "GOCACHE": str(cache / "build"),
                "GOPATH": str(cache / "path"),
                "GOTOOLCHAIN": "local",
            },
        )
        self.assert_exit(proc, 1, CHANGED, " M testdata/c.json")
