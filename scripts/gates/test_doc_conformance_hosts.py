"""Tests for section 5 of scripts/check-doc-conformance.sh, run through its command line.

Section 5 refuses the hosts of the real companies the example cast replaced, in any
tracked file. Each test copies the script into a throwaway git repository, writes and
stages files, runs the script there and reads the hosts it reports. Every host is
assembled from parts, so this file holds none of its own: the section reads it too.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import re
import shutil
import tempfile
import unittest
from pathlib import Path

from ratchet_harness import GATES, GateRepo

SCRIPT = GATES.parent / "check-doc-conformance.sh"
REPORT = re.compile(r"^::error::a real company the example cast replaced is back: ", re.MULTILINE)
ACME = "research.acme" + ".com"
AP = "ap" + ".org"
NYT = "nytimes" + ".com"
PRODUCT = "clau" + "de.ai"


class ReplacedHostsTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        self.repo = GateRepo(Path(tmp))
        shutil.copy2(SCRIPT, self.repo.root / "scripts" / SCRIPT.name)
        self.repo.git("add", "-A")

    def reported(self) -> list[str]:
        """Run the docs check; return the file:line of each line section 5 reports."""
        proc = self.repo.run_command(["bash", f"scripts/{SCRIPT.name}"])
        rows = []
        for block in REPORT.split(proc.stdout)[1:]:
            rows += [
                line.split(":", 2)[0] + ":" + line.split(":", 2)[1]
                for line in block.splitlines()[1:]
                if not line.startswith("::")
            ]
        return sorted(rows)

    def test_a_host_comes_back_in_any_file_in_any_case_and_at_a_line_start(self) -> None:
        self.repo.write("sdk/go/x_test.go", f"// signs as {ACME.upper()}\n")
        self.repo.write("website/src/pages/a.astro", f"{AP}/news at the start\n")
        self.repo.write("docs/c.md", f"the agent ran on {PRODUCT}\n")
        self.assertEqual(
            self.reported(), ["docs/c.md:1", "sdk/go/x_test.go:1", "website/src/pages/a.astro:1"]
        )

    def test_a_history_file_is_left_out_by_its_path_not_by_its_name_in_a_line(self) -> None:
        self.repo.write("docs/design-history.md", f"the example once used {NYT}\n")
        self.repo.write("sdk/ts/y.ts", f"// see docs/design-history.md; {NYT}\n")
        self.assertEqual(self.reported(), ["sdk/ts/y.ts:1"])

    def test_a_host_the_list_does_not_name_is_not_reported(self) -> None:
        self.repo.write("docs/d.md", "a source at techcrunch" + ".com and arxiv" + ".org\n")
        self.assertEqual(self.reported(), [])


if __name__ == "__main__":
    unittest.main()
