"""Tests for scripts/check-tree-unchanged.sh, which fails a command that changes the tree.

Each test copies the script into a throwaway git repository, on a PATH that holds
only the system tools the script and the planted commands use, and runs a command
through it. The last test plants a Go test that rewrites its own corpus, the shape
the script exists to refuse in the Makefile's test runs.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import shutil
import unittest
from typing import TYPE_CHECKING

from script_harness import ToolTestCase

if TYPE_CHECKING:
    import subprocess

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


class TreeUnchangedTest(ToolTestCase):
    TOOLS = ("bash", "cp", "dirname", "git", "mktemp", "rm", "sh")

    def setUp(self) -> None:
        super().setUp()
        self.repo.copy_script("check-tree-unchanged.sh")
        self.repo.write(".gitignore", "__pycache__/\nbin/\n*.got\n")
        self.repo.write("tracked.txt", "committed\n")
        self.repo.commit("base")

    def run_script(
        self, *command: str, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        return self.repo.run_tool("bash", "scripts/check-tree-unchanged.sh", *command, env=env)

    def test_a_command_that_changes_nothing_passes_with_its_own_status(self) -> None:
        self.assert_exit(self.run_script("sh", "-c", "true"), 0)
        self.assert_exit(self.run_script("sh", "-c", "exit 3"), 3)

    def test_no_command_is_a_usage_error(self) -> None:
        self.assert_exit(self.run_script(), 2, "usage:")

    def test_a_changed_tracked_file_fails_and_is_named(self) -> None:
        proc = self.run_script("sh", "-c", "echo rewritten > tracked.txt")
        self.assert_exit(proc, 1, CHANGED, "M\ttracked.txt")

    def test_a_removed_tracked_file_fails_and_is_named(self) -> None:
        self.assert_exit(self.run_script("rm", "tracked.txt"), 1, CHANGED, "D\ttracked.txt")

    def test_a_new_file_git_does_not_ignore_fails_and_is_named(self) -> None:
        proc = self.run_script("sh", "-c", "echo new > new.txt")
        self.assert_exit(proc, 1, CHANGED, "A\tnew.txt")

    def test_a_rendering_git_ignores_passes(self) -> None:
        self.assert_exit(self.run_script("sh", "-c", "echo rendering > tracked.txt.got"), 0)

    def test_an_edit_made_before_the_run_does_not_count(self) -> None:
        self.repo.write("tracked.txt", "edited by hand\n", stage=False)
        self.repo.write("untracked.txt", "made by hand\n", stage=False)
        self.assert_exit(self.run_script("sh", "-c", "true"), 0)

    def test_an_edited_file_that_changes_again_fails_and_is_named(self) -> None:
        self.repo.write("tracked.txt", "edited by hand\n", stage=False)
        proc = self.run_script("sh", "-c", "echo again >> tracked.txt")
        self.assert_exit(proc, 1, CHANGED, "M\ttracked.txt")

    def test_content_moved_between_untracked_files_fails_and_both_are_named(self) -> None:
        self.repo.write("a.txt", "first\n", stage=False)
        self.repo.write("b.txt", "second\n", stage=False)
        proc = self.run_script("sh", "-c", "cp a.txt c && cp b.txt a.txt && cp c b.txt && rm c")
        self.assert_exit(proc, 1, CHANGED, "M\ta.txt", "M\tb.txt")

    def test_the_real_index_is_left_as_it_was(self) -> None:
        self.repo.write("staged.txt", "staged by hand\n")
        self.repo.write("tracked.txt", "edited, not staged\n", stage=False)
        self.repo.write("untracked.txt", "not added\n", stage=False)
        index = self.repo.root / ".git" / "index"
        before = index.read_bytes()
        self.assert_exit(self.run_script("sh", "-c", "true"), 0)
        self.assertEqual(index.read_bytes(), before, "the run changed the real index")

    def test_a_skip_worktree_flag_in_the_real_index_does_not_hide_a_write(self) -> None:
        self.repo.git("update-index", "--skip-worktree", "tracked.txt")
        proc = self.run_script("sh", "-c", "echo rewritten > tracked.txt")
        self.assert_exit(proc, 1, CHANGED, "M\ttracked.txt")

    def test_a_repository_with_no_commit_is_recorded_from_the_empty_tree(self) -> None:
        self.repo.git("update-ref", "-d", "HEAD")
        self.assert_exit(self.run_script("sh", "-c", "true"), 0)
        proc = self.run_script("sh", "-c", "echo new > new.txt")
        self.assert_exit(proc, 1, CHANGED, "A\tnew.txt")

    def test_a_tracked_file_that_matches_gitignore_is_watched(self) -> None:
        self.repo.write("kept.txt.got", "committed on purpose\n", stage=False)
        self.repo.git("add", "-f", "kept.txt.got")
        self.repo.commit("a tracked file git would ignore")
        proc = self.run_script("sh", "-c", "echo rewritten > kept.txt.got")
        self.assert_exit(proc, 1, CHANGED, "M\tkept.txt.got")

    def test_a_tree_git_cannot_record_fails(self) -> None:
        shutil.rmtree(self.repo.root / ".git")
        proc = self.run_script("sh", "-c", "echo rewritten > tracked.txt")
        self.assert_exit(proc, 2, "git cannot record the working tree")

    def test_a_go_test_that_rewrites_its_corpus_fails(self) -> None:
        self.repo.write("go.mod", "module example.test/p\n\ngo 1.26\n")
        self.repo.write("testdata/c.json", '{"committed": true}\n')
        self.repo.write("p_test.go", REWRITING_TEST)
        self.repo.commit("a test that rewrites its corpus")
        self.repo.link("go")
        cache = self.tempdir()
        go_env = {
            "HOME": str(cache),
            "GOCACHE": str(cache / "build"),
            "GOPATH": str(cache / "path"),
        }
        proc = self.run_script(
            "go", "test", "-count=1", "./...", env={**go_env, "GOTOOLCHAIN": "local"}
        )
        self.assert_exit(proc, 1, CHANGED, "M\ttestdata/c.json")


if __name__ == "__main__":
    unittest.main()
