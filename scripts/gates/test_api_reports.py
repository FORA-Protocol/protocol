"""Tests that the TypeScript comparison reads each committed API report as API Extractor
declares it.

The comparison pairs every line of a report with the declaration it belongs to, by the
name the entry point exports it as (api_diff.declared). These tests read the reports
committed under sdk/ts/api and require those names to be the ones the type checker of
API Extractor's program lists for the entry point, so a report shape the parser does not
know fails here before it pairs a line wrongly.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from api_diff import SDKS, committed_reports, declared, extracted
from scope import REPO_ROOT


class CommittedReportsTest(unittest.TestCase):
    def test_each_committed_report_declares_the_names_its_entry_point_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rows = extracted(Path(tmp), SDKS["ts"].manifest)
        self.assertEqual({row["path"] for row in rows}, committed_reports())
        renamed = []
        for row in rows:
            text = (REPO_ROOT / row["path"]).read_text(encoding="utf-8")
            with self.subTest(report=row["path"]):
                self.assertEqual({name for name, _ in declared(text)}, set(row["exports"]))
            renamed += [n for n in ("Document", "Request", "Window") if f"{n}_2 as {n}" in text]
        # The declarations API Extractor renames are in the tree, so the check covers them.
        self.assertEqual(set(renamed), {"Document", "Request", "Window"})


if __name__ == "__main__":
    unittest.main()
