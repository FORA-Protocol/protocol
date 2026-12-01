"""Tests for section 5 of scripts/check-doc-conformance.sh, and for the history-file
filter it shares with section 1, run through its command line.

Section 5 refuses the hosts and identifiers of the real companies the example cast
replaced, in any tracked file; section 1 refuses removed identifiers in the
documentation. Each test copies the script into a throwaway git repository, then
copies each file the script reports as required and missing there, so the script
exits 0 until a test plants a refused line. It writes and stages files, runs the
script and reads the exit code and the file:line of each line one section
reports. Every refused sample is assembled from parts, so this file holds none of
its own: section 5 reads it too.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import re
import unittest
from itertools import takewhile

from ratchet_harness import RepoTestCase

SCRIPT = "scripts/check-doc-conformance.sh"
# The script's report of a file its other sections require.
MISSING = re.compile(
    r"^::error::check-doc-conformance: required file missing .*: (\S+)$", re.MULTILINE
)
# The header each section prints above the lines it refuses.
REPLACED = re.compile(r"^::error::a real company the example cast replaced is back: ", re.MULTILINE)
REMOVED = re.compile(r"^::error::removed/renamed identifier still present: ", re.MULTILINE)
ACME = "research.acme" + ".com"
# The name a company's examples used, in the forms the recast replaced, and the
# forms of the same word the docs check leaves alone.
NAME = "Acm" + "e"
AP = "ap" + ".org"
NYT = "nytimes" + ".com"
PRODUCT = "clau" + "de.ai"
# A scanner maker's registered DICOM UID root, which the imaging examples once used.
UID_ROOT = "1.2.840." + "113619"
# That scanner maker's name.
MAKER = "GE Medical" + " Systems"
# An identifier section 1 refuses in the documentation.
RETIRED = "max_display" + "_words"


class ReplacedHostsTest(RepoTestCase):
    def prepare(self) -> None:
        """Copy the script, then the files it reports as required and missing."""
        self.repo.copy_paths(SCRIPT, stage=True)
        required = MISSING.findall(self.repo.run_command(["bash", SCRIPT]).stdout)
        self.assertTrue(required, "the script reports no required file")
        self.repo.copy_paths(*required, stage=True)

    def reported(self, header: re.Pattern[str] = REPLACED) -> tuple[int, list[str]]:
        """Run the docs check; return its exit code and each file:line listed under `header`."""
        proc = self.repo.run_command(["bash", SCRIPT])
        rows = []
        for block in header.split(proc.stdout)[1:]:
            # The listed lines run up to the next header, which starts with `::`.
            listed = takewhile(lambda line: not line.startswith("::"), block.splitlines()[1:])
            rows += [":".join(line.split(":", 2)[:2]) for line in listed]
        return proc.returncode, sorted(rows)

    def test_a_host_comes_back_in_any_file_in_any_case_and_at_a_line_start(self) -> None:
        self.repo.write("sdk/go/x_test.go", f"// signs as {ACME.upper()}\n")
        self.repo.write("website/src/pages/a.astro", f"{AP}/news at the start\n")
        self.repo.write("docs/c.md", f"the agent ran on {PRODUCT}\n")
        self.repo.write("docs/d.md", f"study {UID_ROOT}.2.55\n")
        self.repo.write("docs/g.md", f"manufacturer: {MAKER.upper()}\n")
        self.assertEqual(
            self.reported(),
            (
                1,
                [
                    "docs/c.md:1",
                    "docs/d.md:1",
                    "docs/g.md:1",
                    "sdk/go/x_test.go:1",
                    "website/src/pages/a.astro:1",
                ],
            ),
        )

    def test_the_recast_name_comes_back_in_each_form_the_recast_replaced(self) -> None:
        self.repo.write("docs/a.md", f"the subscriber, {NAME} AI\n")
        self.repo.write("docs/b.md", f"legal_name: {NAME} GmbH\n")
        self.repo.write("docs/c.md", f"signed by iam.{NAME.lower()}.example\n")
        self.repo.write("docs/d.md", f"aud: exchange.{NAME.lower()}.internal\n")
        self.repo.write("docs/e.md", f'unit: "{NAME.lower()}:widgets"\n')
        self.repo.write("docs/f.md", f'legal_entity: "{NAME}"\n')
        self.repo.write("docs/g.md", f"budget_scope: deal:{NAME.lower()}-acquisition\n")
        self.repo.write("docs/h.md", f"internal://crm/account/{NAME.upper()}-001\n")
        self.assertEqual(
            self.reported(),
            (1, [f"docs/{c}.md:1" for c in "abcdefgh"]),
        )

    def test_the_protocol_an_underscore_host_and_a_generator_comment_are_not_the_name(
        self,
    ) -> None:
        self.repo.write("docs/a.md", f"Follows the {NAME.upper()} HTTP-01 pattern\n")
        self.repo.write("docs/b.md", f"an {NAME.upper()}-style challenge\n")
        self.repo.write("docs/c.md", f'"_{NAME.lower()}.example", // underscores\n')
        self.repo.write(
            "docs/d.md", f"http://api.{NAME.lower()}.com or https://{NAME.lower()}.com/grpc\n"
        )
        self.assertEqual(self.reported(), (0, []))

    def test_a_history_file_is_left_out_by_its_path_not_by_its_name_in_a_line(self) -> None:
        self.repo.write("docs/design-history.md", f"the example once used {NYT}\n")
        self.repo.write("sdk/ts/y.ts", f"// see docs/design-history.md; {NYT}\n")
        self.assertEqual(self.reported(), (1, ["sdk/ts/y.ts:1"]))

    def test_section_1_leaves_out_a_history_file_by_its_path_not_by_its_name_in_a_line(
        self,
    ) -> None:
        self.repo.write("docs/design-history.md", f"{RETIRED} was retired\n")
        self.assertEqual(self.reported(REMOVED), (0, []))
        self.repo.write("docs/f.md", f"see docs/design-history.md; {RETIRED} is back\n")
        self.assertEqual(self.reported(REMOVED), (1, ["docs/f.md:1"]))

    def test_each_section_lists_only_its_own_lines(self) -> None:
        self.repo.write("docs/f.md", f"{RETIRED} is back\n")
        self.repo.write("docs/h.md", f"the agent ran on {PRODUCT}\n")
        self.assertEqual(self.reported(REMOVED), (1, ["docs/f.md:1"]))
        self.assertEqual(self.reported(), (1, ["docs/h.md:1"]))

    def test_the_check_passes_without_a_listed_host_and_a_near_miss_is_not_one(self) -> None:
        self.assertEqual(self.reported(), (0, []))
        self.repo.write("docs/d.md", "a source at techcrunch" + ".com and arxiv" + ".org\n")
        self.repo.write("docs/e.md", "sn" + AP + " and signa" + "ture.com are other hosts\n")
        self.repo.write("docs/design-history.md", f"the example once used {NYT}\n")
        self.assertEqual(self.reported(), (0, []))


if __name__ == "__main__":
    unittest.main()
