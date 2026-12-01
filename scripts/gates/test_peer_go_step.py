"""Tests for the Go peer suite's step, scripts/peer-go-step.sh, run through sh.

The step checks the Go peer test files through `go list` before it runs them. Each
test runs it in a throwaway repository holding one *_peer_test.go file, with a stub
`go` on PATH that records GOFLAGS and answers `go list` as the test says:

- a `go list` that fails stops the step with go's own error, never with a claim that
  the peernet build leaves a file out;
- a listing that does leave the file out is still reported as such;
- every go call carries -buildvcs=false, so a checkout the container's user does not
  own (git then refuses to read it) cannot fail the listing.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from script_harness import ScriptTestCase

if TYPE_CHECKING:
    import subprocess

PEER_FILE = "sdk/go/pkg/a_peer_test.go"


class PeerGoStepTest(ScriptTestCase):
    COPIES = ("scripts/peer-go-step.sh",)

    def run_step(self, listing: str) -> subprocess.CompletedProcess[str]:
        """Run the step with `go list` answering `listing`: "fail", or an empty list."""
        self.repo.write(PEER_FILE, "//go:build peernet\n", stage=False)
        self.repo.stub(
            "go",
            f'printf "%s\\n" "$GOFLAGS" >> "$HOME/goflags"\n'
            f'if [ "$1" = list ] && [ {listing} = fail ]; then\n'
            '    echo "go: planted listing failure" >&2\n'
            "    exit 1\n"
            "fi",
        )
        return self.repo.run_with_path("sh", "-eu", "scripts/peer-go-step.sh")

    def flags_seen(self) -> list[str]:
        """The GOFLAGS of every go call the step made, one entry per call."""
        return (self.repo.root / "goflags").read_text().splitlines()

    def test_a_failing_go_list_stops_the_step_with_gos_own_error(self) -> None:
        proc = self.run_step("fail")
        self.assert_exit(proc, 1, "go: planted listing failure", "peer-suites: go list failed")
        self.assertNotIn("leaves out", proc.stderr)

    def test_a_listing_that_leaves_the_peer_file_out_is_reported(self) -> None:
        proc = self.run_step("empty")
        self.assert_exit(proc, 1, "the peernet build leaves out ")
        self.assertTrue(proc.stderr.rstrip().endswith(PEER_FILE), proc.stderr)

    def test_every_go_call_lists_without_vcs_stamping(self) -> None:
        for listing in ("fail", "empty"):
            with self.subTest(listing=listing):
                (self.repo.root / "goflags").unlink(missing_ok=True)
                self.run_step(listing)
                seen = self.flags_seen()
                self.assertTrue(seen, "the step called no go")
                for flags in seen:
                    self.assertIn("-buildvcs=false", flags.split())


if __name__ == "__main__":
    unittest.main()
