"""Tests for section 5 of scripts/check-doc-conformance.sh, run through its command line.

Section 5 refuses the hosts of the real companies the example cast replaced, in any
tracked file. Each test copies the script, and the three files its other sections
require, into a throwaway git repository, so the script exits 0 there until a test
plants a host. It writes and stages files, runs the script and reads the exit code
and the hosts it reports. Every host is assembled from parts, so this file holds
none of its own: the section reads it too.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import re
import shutil
import unittest

from ratchet_harness import RepoTestCase
from scope import REPO_ROOT

SCRIPT = "scripts/check-doc-conformance.sh"
# The files the script's other sections require, so it passes until a test plants a host.
REQUIRED = (
    "proto/fora/v1/fora.proto",
    "website/src/content/docs/components/transaction-log/event-types.mdx",
    "website/src/content/docs/protocol/authentication.mdx",
)
REPORT = re.compile(r"^::error::a real company the example cast replaced is back: ", re.MULTILINE)
ACME = "research.acme" + ".com"
AP = "ap" + ".org"
NYT = "nytimes" + ".com"
PRODUCT = "clau" + "de.ai"


class ReplacedHostsTest(RepoTestCase):
    def prepare(self) -> None:
        """Copy the script and the files its other sections require."""
        for path in (SCRIPT, *REQUIRED):
            (self.repo.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / path, self.repo.root / path)
        self.repo.git("add", "-A")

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
        self.assertEqual(
            self.reported(),
            (1, ["docs/c.md:1", "sdk/go/x_test.go:1", "website/src/pages/a.astro:1"]),
        )

    def test_a_history_file_is_left_out_by_its_path_not_by_its_name_in_a_line(self) -> None:
        self.repo.write("docs/design-history.md", f"the example once used {NYT}\n")
        self.repo.write("sdk/ts/y.ts", f"// see docs/design-history.md; {NYT}\n")
        self.assertEqual(self.reported(), (1, ["sdk/ts/y.ts:1"]))

    def test_the_check_passes_without_a_listed_host_and_a_near_miss_is_not_one(self) -> None:
        self.assertEqual(self.reported(), (0, []))
        self.repo.write("docs/d.md", "a source at techcrunch" + ".com and arxiv" + ".org\n")
        self.repo.write("docs/e.md", "sn" + AP + " and signa" + "ture.com are other hosts\n")
        self.repo.write("docs/design-history.md", f"the example once used {NYT}\n")
        self.assertEqual(self.reported(), (0, []))


if __name__ == "__main__":
    unittest.main()
