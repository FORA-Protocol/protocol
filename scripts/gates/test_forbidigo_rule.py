"""Tests for the forbidigo rule in .golangci.yml: no Go SDK test reads a switch.

The test runs the pinned golangci-lint, with this repository's own .golangci.yml,
over a throwaway module that plants each form of a switch read where the rule
applies, and the same read where it does not. A change to the rule's pattern, its
analyze-types setting or its path scope changes what is reported, and fails here.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import re
import shutil
import tempfile
import unittest
from pathlib import Path

from ratchet_harness import GATES, GateRepo

CONFIG = GATES.parents[1] / ".golangci.yml"

# The planted module: path -> source. Each line that reads a switch is marked with
# the identifier forbidigo must report on it, or with "allowed" where it must not.
PLANTED = {
    "go.mod": "module example.test/m\n\ngo 1.26\n",
    "sdk/go/p/gen_p_vectors_test.go": """package p

import (
\t"flag"
\t"os"
\txos "os"
\t"testing"
)

var update = flag.Bool("update", false, "") // flag.Bool

func TestGenerateP(t *testing.T) {
\t_ = os.Getenv("REGEN")  // os.Getenv
\t_, _ = xos.LookupEnv("R") // xos.LookupEnv
\tenviron := os.Environ    // os.Environ
\t_ = environ()
\tif testing.Short() || len(os.Args) > 1 || *update { // testing.Short, os.Args
\t\tt.Skip()
\t}
}
""",
    "sdk/go/p/helper_test.go": """package p

import "os"

func regen() bool { return os.Getenv("REGEN") != "" } // os.Getenv
""",
    "sdk/go/internal/vectorio/vectorio.go": """package vectorio

import "os"

var Regen = os.Getenv("REGEN") // os.Getenv
""",
    "sdk/go/p/p.go": """package p

import "os"

var configured = os.Getenv("FORA_X") // allowed: not a test
""",
    "conformance/c_test.go": """package conformance

import (
\t"os"
\t"testing"
)

func TestC(t *testing.T) { _ = os.Getenv("X") } // allowed: not under sdk/go
""",
}

REPORT = re.compile(r"^(\S+?):(\d+):\d+: use of `([^`]+)` forbidden", re.MULTILINE)


def expected() -> set[tuple[str, int, str]]:
    """Return (path, line, identifier) for every read the planted module marks."""
    out = set()
    for path, src in PLANTED.items():
        for n, line in enumerate(src.splitlines(), start=1):
            _, _, mark = line.partition("// ")
            if mark and not mark.startswith("allowed"):
                out |= {(path, n, name.strip()) for name in mark.split(",")}
    return out


class ForbidigoRuleTest(unittest.TestCase):
    def test_every_switch_read_in_a_sdk_test_is_reported_and_nothing_else(self) -> None:
        lint = shutil.which("golangci-lint")
        if lint is None:
            self.fail("golangci-lint is not installed: run scripts/gates/go-tools.sh install")
        repo = GateRepo(Path(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, repo.root)
        shutil.copy(CONFIG, repo.root / ".golangci.yml")
        for path, src in PLANTED.items():
            repo.write(path, src, stage=False)
        # golangci-lint caches results by package path and content, with the absolute
        # paths of the run that filled the cache; a fresh cache keeps them this run's.
        cache = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, cache)
        proc = repo.run_command(
            [lint, "run", "--enable-only", "forbidigo", "./..."],
            env={"GOLANGCI_LINT_CACHE": str(cache)},
        )
        got = {(p, int(n), ident) for p, n, ident in REPORT.findall(proc.stdout)}
        self.assertEqual(got, expected(), proc.stdout + proc.stderr)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
