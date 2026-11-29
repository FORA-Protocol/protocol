"""The test case for a scanner of this directory, run in a throwaway repository."""

from __future__ import annotations

from pathlib import Path

from formats import parse_lines
from ratchet_harness import RepoTestCase
from scope import lines


def dash(number: int | None) -> str:
    """Return a row field as the scanner printed it: the number, or `-` for none."""
    return "-" if number is None else str(number)


class ScannerTestCase(RepoTestCase):
    """A test case for one scanner of this directory, named by `scanner`.

    `self.repo` is a fresh RatchetRepo holding a copy of the scanner, and `gate`
    runs a copy of the scanner's gate script, scripts/gates/gate-<name>.sh, whose
    name is the scanner's with hyphens for underscores.
    """

    scanner = ""
    # The message of a row that names a line, for a scanner whose rows all carry one.
    message = ""

    def prepare(self) -> None:
        """Copy the scanner into the repository."""
        self.repo.copy(self.scanner)

    def scanned(self) -> list[tuple[str, str, str, str, str]]:
        """Run the scanner from the root; return its (path, line, rule, size, message) rows.

        The rows are read by the ratchet's own reader, so a row it would refuse fails here.
        """
        proc = self.repo.script(self.scanner)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [
            (r.path, dash(r.line), r.rule, dash(r.size), r.message)
            for r in parse_lines(proc.stdout)
        ]

    def file_rows(self) -> list[tuple[str, str, str, str]]:
        """Return the (path, rule, size, message) rows, each about a whole file."""
        rows = self.scanned()
        self.assertEqual([at for _, at, *_ in rows], ["-"] * len(rows), "whole-file rows")
        return [(path, rule, size, message) for path, _, rule, size, message in rows]

    def named_lines(self) -> list[tuple[str, str, str]]:
        """Return (path, rule, the named line's stripped text) for each row.

        Each row must name a line, measure nothing and carry `message`. Lines are
        counted at each newline, as the ratchet counts them.
        """
        rows = []
        for path, at, rule, size, message in self.scanned():
            self.assertEqual((size, message), ("-", self.message))
            text = lines((self.repo.root / path).read_text())[int(at) - 1]
            rows.append((path, rule, text.strip()))
        return rows

    def gate(self, command: str) -> tuple[int, str]:
        """Run the scanner's gate script with `command`; return its exit code and output."""
        proc = self.repo.gate(Path(self.scanner).stem.replace("_", "-"), command)
        return proc.returncode, proc.stdout + proc.stderr
