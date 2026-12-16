"""Tests for carrying a baseline entry when its finding's code moves to another file.

A finding that points at a line is identified by its file, so moving its code
makes it a new finding and its entry one that no longer occurs. `record --base-ref`
carries the entry to the finding's new file when the finding moved with its line
(same rule, message and line text) and git reports the new file as a rename or a
copy of the old one, and the --base-ref check accepts the carried entry. The same
finding in any other file is new, so a carried entry needs git's report that the
file moved, and the debt can never grow.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from ratchet_harness import A_GO, NEW, F, H, RepoTestCase, entry

if TYPE_CHECKING:
    import subprocess

# The code that follows H in pkg/a.go on main, and moves with it. It is most of the file,
# so git reports a new file that holds H and this code as a copy of pkg/a.go.
REST = "func k() { m() }\nfunc m() { n() }\nfunc n() { o() }\nfunc o() {}\n"
# A file that main holds too, and its code there, which is none of pkg/a.go's.
OTHER = "pkg/other.go"
OTHER_GO = "package a\n\nfunc q() { r() }\nfunc r() {}\n"
ADDED = "baseline entries added since main"


class MoveCase(RepoTestCase):
    """On main, pkg/a.go holds two baselined findings, at the lines F and H."""

    rule, message = "errcheck", "unchecked"
    f_size: int | None = None
    h_size: int | None = None

    def setUp(self) -> None:
        super().setUp()
        self.repo.introduce_gate()
        self.repo.write("pkg/a.go", A_GO + REST)
        self.repo.write(OTHER, OTHER_GO)
        self.record_rows([self.at("pkg/a.go", F, self.f_size), self.at("pkg/a.go", H, self.h_size)])
        self.repo.branch_off_main("introduce the gate")

    def at(self, path: str, text: str, size: int | None = None) -> str:
        """Return the row of a finding at the line `text` of `path`, as the file is now."""
        return self.repo.row_at(path, self.rule, self.message, text, size)

    def move_h_to(self, path: str, text: str = H, rest: str = REST) -> None:
        """Move the line H out of pkg/a.go to the end of `path`, as `text`, with `rest`."""
        self.repo.write("pkg/a.go", f"package a\n\n{F}\n")
        had = (self.repo.root / path).read_text() if (self.repo.root / path).exists() else ""
        self.repo.write(path, f"{had}{text}\n{rest}")

    def assert_git_reports(self, status: str, *paths: str) -> None:
        """Assert that git reports `status` (A, M, R or C) for `paths` since main."""
        found = self.repo.git("diff", "--name-status", "-M", "-C", "main")
        self.assertRegex(found, rf"(?m)^{status}\d*\t" + "\t".join(paths) + "$")

    def check_base(self, rows: list[str]) -> subprocess.CompletedProcess[str]:
        return self.repo.run_base("check", rows)

    def assert_new(self, rows: list[str], path: str) -> None:
        """Assert that the finding at the line H of `path` is new: `record --base-ref`
        refuses it, and so does the --base-ref check of a baseline written to hold it."""
        proc = self.repo.run_base("record", rows)
        self.assert_fails(proc, NEW, f"{path}: [{self.rule}] {self.message} (at: {H})")
        self.assertNotIn(path, [e["path"] for e in self.repo.entries()])
        hand_made = [*self.repo.entries(), entry(path, self.rule, self.message, source=H)]
        self.repo.write_entries(hand_made)
        self.assert_fails(self.check_base(rows), ADDED, f"{path}: [{self.rule}]")


class MoveTest(MoveCase):
    def test_a_split_carries_the_moved_finding_and_keeps_the_rest(self) -> None:
        self.move_h_to("pkg/b.go")
        self.assert_git_reports("C", "pkg/a.go", "pkg/b.go")
        rows = [self.at("pkg/a.go", F), self.at("pkg/b.go", H)]
        self.assert_fails(self.repo.run("check", rows), "`record --base-ref REF` carries")
        proc = self.repo.run_base("record", rows)
        self.assert_passes(proc)
        self.assertIn(f"pkg/b.go: [errcheck] unchecked (at: {H}) (from pkg/a.go)", proc.stderr)
        self.assertEqual(
            self.repo.entries(),
            [
                entry("pkg/a.go", self.rule, self.message, source=F),
                entry("pkg/b.go", self.rule, self.message, source=H),
            ],
        )
        self.assert_passes(self.repo.run("check", rows))
        proc = self.check_base(rows)
        self.assert_passes(proc)
        self.assertIn("(from pkg/a.go)", proc.stderr)

    def test_a_renamed_file_keeps_the_entries_of_its_lines(self) -> None:
        self.repo.git("mv", "pkg/a.go", "pkg/b.go")
        self.assert_git_reports("R", "pkg/a.go", "pkg/b.go")
        rows = [self.at("pkg/b.go", F), self.at("pkg/b.go", H)]
        self.assert_passes(self.repo.run_base("record", rows))
        self.assertEqual({e["path"] for e in self.repo.entries()}, {"pkg/b.go"})
        self.assert_passes(self.check_base(rows))

    def test_without_the_base_ref_record_carries_nothing_to_another_file(self) -> None:
        self.move_h_to("pkg/b.go")
        rows = [self.at("pkg/a.go", F), self.at("pkg/b.go", H)]
        self.assert_fails(self.repo.run("record", rows), NEW, "pkg/b.go: [errcheck]")
        kept = entry("pkg/a.go", self.rule, self.message, source=F)
        self.assertEqual(self.repo.entries(), [kept])

    def test_a_move_into_a_file_that_exists_is_a_new_finding(self) -> None:
        self.move_h_to(OTHER)
        self.assert_git_reports("M", OTHER)
        self.assert_new([self.at("pkg/a.go", F), self.at(OTHER, H)], OTHER)

    def test_a_line_in_a_file_renamed_from_another_file_is_a_new_finding(self) -> None:
        # The line leaves pkg/a.go. The file that holds it now is a rename, but of
        # pkg/other.go, not of the file the line was in.
        self.repo.git("mv", OTHER, "pkg/b.go")
        self.move_h_to("pkg/b.go", rest="")
        self.assert_git_reports("R", OTHER, "pkg/b.go")
        self.assert_new([self.at("pkg/a.go", F), self.at("pkg/b.go", H)], "pkg/b.go")

    def test_the_same_line_in_an_unrelated_new_file_is_a_new_finding(self) -> None:
        # The change removes the line from pkg/a.go and writes it in a file that holds
        # too little of pkg/a.go for git to report a copy.
        self.move_h_to("pkg/b.go", rest="")
        self.assert_git_reports("A", "pkg/b.go")
        self.assert_new([self.at("pkg/a.go", F), self.at("pkg/b.go", H)], "pkg/b.go")

    def test_a_line_edited_as_it_moved_is_a_new_finding(self) -> None:
        edited = "func h() { k(1) }"
        self.move_h_to("pkg/b.go", text=edited)
        self.assert_git_reports("C", "pkg/a.go", "pkg/b.go")
        rows = [self.at("pkg/a.go", F), self.at("pkg/b.go", edited)]
        self.assert_fails(self.repo.run_base("record", rows), NEW, f"(at: {edited})")
        self.assertNotIn("pkg/b.go", [e["path"] for e in self.repo.entries()])

    def test_a_copied_line_is_a_new_finding(self) -> None:
        self.repo.write("pkg/a.go", A_GO + REST + "func p() {}\n")
        self.repo.write("pkg/b.go", f"{H}\n{REST}")
        self.assert_git_reports("C", "pkg/a.go", "pkg/b.go")
        self.assert_new(
            [self.at("pkg/a.go", F), self.at("pkg/a.go", H), self.at("pkg/b.go", H)], "pkg/b.go"
        )

    def test_one_moved_finding_carries_one_entry(self) -> None:
        self.move_h_to("pkg/b.go")
        self.move_h_to("pkg/c.go")
        self.assert_git_reports("C", "pkg/a.go", "pkg/c.go")
        rows = [self.at("pkg/a.go", F), self.at("pkg/b.go", H), self.at("pkg/c.go", H)]
        self.assert_new(rows, "pkg/c.go")
        self.assertIn(entry("pkg/b.go", self.rule, self.message, source=H), self.repo.entries())


class SizedMoveTest(MoveCase):
    """Findings that measure a size: a moved one may not be worse than its entry."""

    rule, message = "funlen", "too long"
    f_size, h_size = 70, 90

    def test_a_moved_finding_keeps_its_size(self) -> None:
        self.move_h_to("pkg/b.go")
        rows = [self.at("pkg/a.go", F, 70), self.at("pkg/b.go", H, 85)]
        self.assert_passes(self.repo.run_base("record", rows))
        self.assertEqual(
            self.repo.entries()[1],
            entry("pkg/b.go", self.rule, self.message, source=H, sizes=[85]),
        )
        self.assert_passes(self.check_base(rows))

    def test_a_moved_finding_that_grew_fails(self) -> None:
        self.move_h_to("pkg/b.go")
        rows = [self.at("pkg/a.go", F, 70), self.at("pkg/b.go", H, 95)]
        self.assert_fails(self.repo.run_base("record", rows), "grew", "(90, 95)")
        entries = self.repo.entries()
        entries[1]["sizes"] = [95]
        self.repo.write_entries(entries)
        self.assert_fails(self.check_base(rows), "baseline sizes raised since main", "(90, 95)")


if __name__ == "__main__":
    unittest.main()
