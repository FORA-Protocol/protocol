"""Tests for section 5 of scripts/check-doc-conformance.sh, and for the history-file
filter it shares with section 1, run through its command line.

Section 5 refuses the hosts of the real companies the example cast replaced, in any
tracked file. Each test copies the script into a throwaway git repository, then
copies each file the script reports as required and missing there, so the script
exits 0 until a test plants a host. It writes and stages files, runs the script
and reads the exit code and the hosts it reports. Every host is assembled from
parts, so this file holds none of its own: the section reads it too.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import re
import unittest

from ratchet_harness import RepoTestCase

SCRIPT = "scripts/check-doc-conformance.sh"
# The script's report of a file its other sections require.
MISSING = re.compile(
    r"^::error::check-doc-conformance: required file missing .*: (\S+)$", re.MULTILINE
)
REPORT = re.compile(r"^::error::a real company the example cast replaced is back: ", re.MULTILINE)
ACME = "research.acme" + ".com"
AP = "ap" + ".org"
NYT = "nytimes" + ".com"
PRODUCT = "clau" + "de.ai"
# A scanner maker's registered DICOM UID root, which the imaging examples once used.
UID_ROOT = "1.2.840." + "113619"
# An identifier section 1 refuses in the documentation.
RETIRED = "max_display" + "_words"


class ReplacedHostsTest(RepoTestCase):
    def prepare(self) -> None:
        """Copy the script, then the files it reports as required and missing."""
        self.repo.copy_files(SCRIPT, stage=True)
        required = MISSING.findall(self.repo.run_command(["bash", SCRIPT]).stdout)
        self.assertTrue(required, "the script reports no required file")
        self.repo.copy_files(*required, stage=True)

    def reported(self) -> tuple[int, list[str]]:
        """Run the docs check; return its exit code and the file:line of each host line."""
        proc = self.repo.run_command(["bash", SCRIPT])
        rows = []
        for block in REPORT.split(proc.stdout)[1:]:
            rows += [
                ":".join(line.split(":", 2)[:2])
                for line in block.splitlines()[1:]
                if not line.startswith("::")
            ]
        return proc.returncode, sorted(rows)

    def test_a_host_comes_back_in_any_file_in_any_case_and_at_a_line_start(self) -> None:
        self.repo.write("sdk/go/x_test.go", f"// signs as {ACME.upper()}\n")
        self.repo.write("website/src/pages/a.astro", f"{AP}/news at the start\n")
        self.repo.write("docs/c.md", f"the agent ran on {PRODUCT}\n")
        self.repo.write("docs/d.md", f"study {UID_ROOT}.2.55\n")
        self.assertEqual(
            self.reported(),
            (
                1,
                ["docs/c.md:1", "docs/d.md:1", "sdk/go/x_test.go:1", "website/src/pages/a.astro:1"],
            ),
        )

    def test_a_history_file_is_left_out_by_its_path_not_by_its_name_in_a_line(self) -> None:
        self.repo.write("docs/design-history.md", f"the example once used {NYT}\n")
        self.repo.write("sdk/ts/y.ts", f"// see docs/design-history.md; {NYT}\n")
        self.assertEqual(self.reported(), (1, ["sdk/ts/y.ts:1"]))

    def test_section_1_leaves_out_a_history_file_by_its_path_not_by_its_name_in_a_line(
        self,
    ) -> None:
        self.repo.write("docs/design-history.md", f"{RETIRED} was retired\n")
        self.assertEqual(self.reported()[0], 0)
        self.repo.write("docs/f.md", f"see docs/design-history.md; {RETIRED} is back\n")
        self.assertEqual(self.reported()[0], 1)

    def test_the_check_passes_without_a_listed_host_and_a_near_miss_is_not_one(self) -> None:
        self.assertEqual(self.reported(), (0, []))
        self.repo.write("docs/d.md", "a source at techcrunch" + ".com and arxiv" + ".org\n")
        self.repo.write("docs/e.md", "sn" + AP + " and signa" + "ture.com are other hosts\n")
        self.repo.write("docs/design-history.md", f"the example once used {NYT}\n")
        self.assertEqual(self.reported(), (0, []))


if __name__ == "__main__":
    unittest.main()
