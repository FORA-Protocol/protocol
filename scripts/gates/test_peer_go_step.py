"""Tests for the Go peer suite's step, scripts/peer-go-step.sh, run the way
scripts/peer-suites.sh runs it: sourced by `sh -euc` after a definition of `proxied`.

Each test runs the step in a throwaway repository holding the *_peer_test.go files it
writes, with a stub `go` on PATH that records the GOFLAGS and the arguments of every call
and answers as the test says: `go list` lists the test files of the in-process build and
of the peernet build, and `go test` prints what the test gives it and exits with the
test's status. The tests cover:

- each refusal before the run: no *_peer_test.go file under sdk/go, a `go list` that
  fails, an in-process build that includes a peer file, a peernet build that leaves one
  out, a test file of another name that only the peernet build includes or that imports
  the peer harness, a test in a peer file not named TestPeer..., and peer files that
  declare no test;
- the verdict of the run: a failing `go test` fails the step, and so does one that exits
  0 without a top-level pass for every declaration of a TestPeer... function in the peer
  files, however the declaration is spaced;
- a passing run, its `go test` command line, and -buildvcs=false on every go call.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from script_harness import SYSTEM_TOOLS, ToolTestCase

if TYPE_CHECKING:
    import subprocess

PEER_FILE = "sdk/go/pkg/a_peer_test.go"
PEER_TEST = "func TestPeerA(t *testing.T) {}\n"
TOP_LEVEL_OK = "--- PASS: TestPeerA (0.01s)\n"

# The runner's own `proxied` only sets the proxy variables; here it only runs its command.
RUN_AS_THE_RUNNER = 'proxied() { "$@"; }\n. scripts/peer-go-step.sh'

# The stub go, run from the repository root as the step runs it. It records each call on
# one line of the root's `calls` file: GOFLAGS, then each argument, separated by tabs.
# `go list` prints, from `inprocess` or (with -tags) `tagged`, each repository path there
# as go lists a test file: absolute, followed by a space. `go test` prints `test-output`
# and exits with the status in `test-exit`.
GO_STUB = r"""
printf "%s" "$GOFLAGS" >> "$PWD/calls"
for a in "$@"; do printf "\t%s" "$a" >> "$PWD/calls"; done
printf "\n" >> "$PWD/calls"
case "$1" in
    list)
        if [ -e "$PWD/list-fails" ]; then
            echo "go: planted listing failure" >&2
            exit 1
        fi
        if [ "$2" = -tags ]; then listing="$PWD/tagged"; else listing="$PWD/inprocess"; fi
        while read -r f; do printf "%s/%s " "$PWD" "$f"; done < "$listing"
        ;;
    test)
        cat "$PWD/test-output"
        exit "$(cat "$PWD/test-exit")"
        ;;
esac
"""


def peer_file(*tests: str) -> str:
    """A peer test file declaring `tests`, each a whole function."""
    return '//go:build peernet\n\npackage pkg\n\nimport "testing"\n\n' + "".join(tests)


class PeerGoStepTest(ToolTestCase):
    TOOLS = (*SYSTEM_TOOLS, "find", "sort", "tr", "uniq")

    def setUp(self) -> None:
        super().setUp()
        self.repo.copy_script("peer-go-step.sh")
        self.repo.stub("go", GO_STUB)
        self.repo.write(PEER_FILE, peer_file(PEER_TEST), stage=False)

    def run_step(
        self,
        *,
        inprocess: tuple[str, ...] = (),
        tagged: tuple[str, ...] = (PEER_FILE,),
        output: str = TOP_LEVEL_OK,
        status: int = 0,
    ) -> subprocess.CompletedProcess[str]:
        """Run the step as the runner does. `go list` lists `inprocess` for the in-process
        build and `tagged` for the peernet build; `go test` prints `output` and exits
        `status`."""
        self.repo.write("inprocess", "".join(f"{f}\n" for f in inprocess), stage=False)
        self.repo.write("tagged", "".join(f"{f}\n" for f in tagged), stage=False)
        self.repo.write("test-output", output, stage=False)
        self.repo.write("test-exit", f"{status}\n", stage=False)
        return self.repo.run_tool("sh", "-euc", RUN_AS_THE_RUNNER)

    def calls(self) -> list[tuple[str, list[str]]]:
        """Every go call the step made: its GOFLAGS and its arguments."""
        path = self.repo.root / "calls"
        lines = path.read_text().splitlines() if path.exists() else []
        return [(line.split("\t")[0], line.split("\t")[1:]) for line in lines]

    def assert_not_run(self) -> None:
        """Assert that the step stopped before `go test`."""
        self.assertNotIn("test", [argv[0] for _, argv in self.calls()])

    def test_no_peer_file_under_sdk_go_is_refused(self) -> None:
        (self.repo.root / PEER_FILE).unlink()
        proc = self.run_step(tagged=())
        self.assert_fails(proc, "peer-suites: no *_peer_test.go file under sdk/go")
        self.assert_not_run()

    def test_a_failing_go_list_stops_the_step_with_gos_own_error(self) -> None:
        self.repo.write("list-fails", "", stage=False)
        proc = self.run_step()
        self.assert_fails(proc, "go: planted listing failure", "peer-suites: go list failed")
        self.assertNotIn("leaves out", proc.stderr)
        self.assert_not_run()

    def test_an_in_process_build_that_includes_a_peer_file_is_refused(self) -> None:
        proc = self.run_step(inprocess=(PEER_FILE,))
        self.assert_fails(proc, "built without the peernet tag: ")
        self.assertTrue(proc.stderr.rstrip().endswith(PEER_FILE), proc.stderr)
        self.assert_not_run()

    def test_a_peernet_build_that_leaves_a_peer_file_out_is_refused(self) -> None:
        proc = self.run_step(tagged=())
        self.assert_fails(proc, "the peernet build leaves out ")
        self.assertTrue(proc.stderr.rstrip().endswith(PEER_FILE), proc.stderr)
        self.assert_not_run()

    def test_a_test_file_only_the_peernet_build_includes_is_refused(self) -> None:
        stray = "sdk/go/pkg/b_test.go"
        self.repo.write(stray, "//go:build peernet\n\npackage pkg\n", stage=False)
        proc = self.run_step(tagged=(PEER_FILE, stray))
        self.assert_fails(proc, "they are not named *_peer_test.go: ")
        self.assertTrue(proc.stderr.rstrip().endswith(stray), proc.stderr)
        self.assert_not_run()

    def test_a_test_file_that_imports_the_peer_harness_is_refused(self) -> None:
        stray = "sdk/go/pkg/c_test.go"
        self.repo.write(
            stray,
            'package pkg\n\nimport "github.com/FORA-Protocol/protocol/sdk/go/internal/peernet"\n',
            stage=False,
        )
        proc = self.run_step(inprocess=(stray,), tagged=(PEER_FILE, stray))
        self.assert_fails(proc, "they are not named *_peer_test.go: ")
        self.assertTrue(proc.stderr.rstrip().endswith(stray), proc.stderr)
        self.assert_not_run()

    def test_a_test_in_a_peer_file_not_named_test_peer_is_refused(self) -> None:
        self.repo.write(
            PEER_FILE, peer_file(PEER_TEST, "func TestOther(t *testing.T) {}\n"), stage=False
        )
        proc = self.run_step()
        self.assert_fails(proc, "func TestOther(", "are not named TestPeer...")
        self.assert_not_run()

    def test_peer_files_that_declare_no_test_are_refused(self) -> None:
        self.repo.write(PEER_FILE, peer_file(), stage=False)
        proc = self.run_step(output="")
        self.assert_fails(proc, "the peer test files declare no TestPeer... test")
        self.assert_not_run()

    def test_a_failing_go_test_fails_the_step_with_its_status(self) -> None:
        proc = self.run_step(output="--- FAIL: TestPeerA (0.01s)\n", status=2)
        self.assert_fails(
            proc, "--- FAIL: TestPeerA", "peer-suites: go test failed (exit 2)", code=2
        )

    def test_a_go_test_that_runs_no_test_fails_naming_the_missing_tests(self) -> None:
        proc = self.run_step(output="ok  \tpkg\t0.01s [no tests to run]\n")
        self.assert_fails(proc, "[no tests to run]", "did not pass at the top level: TestPeerA")

    def test_only_a_top_level_pass_counts(self) -> None:
        proc = self.run_step(output="    --- PASS: TestPeerA/leg (0.01s)\n")
        self.assert_fails(proc, "did not pass at the top level: TestPeerA")

    def test_a_declaration_spaced_before_its_parameters_must_pass_too(self) -> None:
        self.repo.write(PEER_FILE, peer_file("func TestPeerA (t *testing.T) {}\n"), stage=False)
        proc = self.run_step(output="ok  \tpkg\t0.01s [no tests to run]\n")
        self.assert_fails(proc, "did not pass at the top level: TestPeerA")
        self.assert_passes(self.run_step())

    def test_a_name_two_packages_declare_must_pass_in_both(self) -> None:
        other = "sdk/go/other/a_peer_test.go"
        self.repo.write(other, peer_file(PEER_TEST), stage=False)
        proc = self.run_step(tagged=(PEER_FILE, other))
        self.assert_fails(proc, "did not pass at the top level: TestPeerA")
        proc = self.run_step(tagged=(PEER_FILE, other), output=TOP_LEVEL_OK + TOP_LEVEL_OK)
        self.assert_passes(proc)

    def test_a_passing_run_runs_the_peer_tests_without_vcs_stamping(self) -> None:
        proc = self.run_step()
        self.assert_passes(proc)
        self.assertIn(TOP_LEVEL_OK.strip(), proc.stdout + proc.stderr)
        calls = self.calls()
        tests = [argv for _, argv in calls if argv[0] == "test"]
        pkg = f"{self.repo.root.resolve()}/sdk/go/pkg"
        self.assertEqual(
            tests,
            [["test", "-v", "-p", "1", "-count=1", "-tags", "peernet", "-run", "^TestPeer", pkg]],
        )
        self.assertEqual(
            [argv[:2] for _, argv in calls],
            [["list", "-f"], ["list", "-tags"], ["mod", "download"], ["test", "-v"]],
        )
        for flags, argv in calls:
            with self.subTest(call=argv[:2]):
                self.assertIn("-buildvcs=false", flags.split())


if __name__ == "__main__":
    unittest.main()
