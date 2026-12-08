"""Tests for the Make lint gate: gate-make-lint.sh with the real, pinned checkmake, read
by the `checkmake` format in scan_formats.py.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from ratchet_harness import RepoTestCase

if TYPE_CHECKING:
    import subprocess

CLEAN = ".PHONY: all clean test\nall:\nclean:\ntest:\n"
# One recipe line over checkmake's default limit of 5.
LONG = "long:\n" + "\techo\n" * 6


class MakeLintGateTest(RepoTestCase):
    def prepare(self) -> None:
        """Copy the gate's helper in, and record the empty baseline of a clean Makefile."""
        self.repo.copy("go-tools.sh", "tool-helper.sh")
        self.repo.write("Makefile", CLEAN)
        self.assert_exit(self.gate("record"), 0)

    def gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        return self.repo.gate("make-lint", *args)

    def test_a_clean_makefile_passes(self) -> None:
        self.assertEqual(self.repo.entries(), [])
        self.assert_exit(self.gate(), 0)

    def test_a_finding_in_a_makefile_or_an_mk_file_fails(self) -> None:
        self.repo.write("Makefile", CLEAN + LONG)
        self.assert_exit(
            self.gate(), 1, "findings not in the baseline", "Makefile: [maxbodylength]"
        )
        self.repo.write("Makefile", CLEAN)
        self.repo.write("scripts/a.mk", CLEAN + LONG)
        self.assert_exit(self.gate(), 1, "scripts/a.mk: [maxbodylength]")

    def test_a_finding_about_no_line_is_reported(self) -> None:
        # A file with no rule has no line for the targets it lacks.
        self.repo.write("a.mk", "X := 1\n")
        self.assert_exit(self.gate(), 1, "a.mk: [minphony]")

    def test_a_checkmake_ini_does_not_disable_a_rule_or_raise_a_limit(self) -> None:
        self.repo.write("checkmake.ini", "[maxbodylength]\nmaxBodyLength = 9\n")
        self.repo.write("Makefile", CLEAN + LONG)
        self.assert_exit(self.gate(), 1, "Makefile: [maxbodylength]")


if __name__ == "__main__":
    unittest.main()
