"""Tests for the forbidigo rule in .golangci.yml: no Go SDK test reads a switch.

The test checks that golangci-lint is the version scripts/gates/go-tools.sh pins,
then runs it, with this repository's own .golangci.yml, over a throwaway module
that plants a read of every identifier the rule's pattern names where the rule
applies, and the same read where it does not, and reads its JSON report the way the
go-lint gate does. A plant that the pattern no longer matches, or an alternative of
the pattern that no plant reads, fails the test, so the plants follow the pattern.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import re
import shutil
import tempfile
from pathlib import Path

from formats import parse_golangci_json
from ratchet_harness import GATES, GateRepo, ProcessTestCase

CONFIG = GATES.parents[1] / ".golangci.yml"

# One read of every identifier the pattern names, in an emitter: flag has two, since
# its alternative is the whole package. Each forbidden line ends with the identifier
# forbidigo must report on it.
EMITTER = """package p

import (
\t"flag"
\t"os"
\txos "os"
\t"syscall"
\t"testing"
)

var update = flag.Bool("update", false, "") // flag.Bool

func TestGenerateP(t *testing.T) {
\t_ = os.Getenv("A")                // os.Getenv
\t_, _ = xos.LookupEnv("B")         // xos.LookupEnv
\tenviron := os.Environ             // os.Environ
\t_ = os.ExpandEnv("$C")            // os.ExpandEnv
\t_, _ = syscall.Getenv("D")        // syscall.Getenv
\t_ = flag.CommandLine              // flag.CommandLine
\t_ = len(os.Args)                  // os.Args
\t_ = testing.Short()               // testing.Short
\t_ = testing.Verbose() || *update  // testing.Verbose
\t_ = environ()
}
"""

# path -> source. A read outside the rule's scope ends with "allowed".
PLANTED = {
    "go.mod": "module example.test/m\n\ngo 1.26\n",
    "sdk/go/p/gen_p_vectors_test.go": EMITTER,
    "sdk/go/p/helper_test.go": (
        'package p\n\nimport "os"\n\nvar regen = os.Getenv("R") // os.Getenv\n'
    ),
    "sdk/go/internal/vectorio/vectorio.go": (
        'package vectorio\n\nimport "os"\n\nvar Regen = os.Getenv("R") // os.Getenv\n'
    ),
    "sdk/go/p/p.go": 'package p\n\nimport "os"\n\nvar configured = os.Getenv("X") // allowed\n',
    "conformance/c_test.go": (
        'package conformance\n\nimport "os"\n\nvar x = os.Getenv("X") // allowed\n'
    ),
}

IDENTIFIER = re.compile(r"use of `([^`]+)` forbidden")


def expected() -> set[tuple[str, int, str]]:
    """Return (path, line, identifier) for every read the planted module marks."""
    out = set()
    for path, src in PLANTED.items():
        for n, line in enumerate(src.splitlines(), start=1):
            mark = line.rpartition("// ")[2] if "// " in line else ""
            if mark and mark != "allowed":
                out.add((path, n, mark))
    return out


def pattern() -> str:
    """Return the forbid pattern of .golangci.yml (the rule has one)."""
    found: list[str] = re.findall(r"- pattern: '([^']+)'", CONFIG.read_text())
    if len(found) != 1:
        raise AssertionError(f"want one forbidigo pattern in {CONFIG}, found {found}")
    return found[0]


def alternatives(pat: str) -> list[str]:
    """Expand the pattern into the identifiers it names, in the forms it uses today:
    `^(A|B|...)$`, each a `pkg\\.Name`, a `pkg\\.(N1|N2)` or a whole package
    `pkg\\..+` (returned as `pkg.`)."""
    body = re.fullmatch(r"\^\((.*)\)\$", pat)
    if body is None:
        raise AssertionError(f"the pattern changed shape: {pat}")
    out = []
    for alt in re.findall(r"[\w/]+\\\.(?:\([^)]*\)|\.\+|\w+)", body.group(1)):
        pkg, _, names = alt.partition("\\.")
        if names == ".+":
            out.append(pkg + ".")
        else:
            out += [f"{pkg}.{n}" for n in names.strip("()").split("|")]
    return out


class ForbidigoRuleTest(ProcessTestCase):
    def test_every_identifier_the_pattern_names_is_planted(self) -> None:
        planted = {ident.replace("xos.", "os.") for _, _, ident in expected()}
        for alt in alternatives(pattern()):
            hits = [p for p in planted if p == alt or (alt.endswith(".") and p.startswith(alt))]
            self.assertTrue(hits, f"no plant reads {alt}, which the pattern names")
        for ident in planted:
            self.assertRegex(ident, pattern(), "a plant the pattern does not name")

    def test_every_switch_read_in_a_sdk_test_is_reported_and_nothing_else(self) -> None:
        repo = GateRepo(Path(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, repo.root)
        repo.copy("go-tools.sh", "tool-helper.sh")
        self.assert_exit(repo.run_command(["bash", "scripts/gates/go-tools.sh", "check"]), 0)
        shutil.copy(CONFIG, repo.root / ".golangci.yml")
        for path, src in PLANTED.items():
            repo.write(path, src, stage=False)
        # golangci-lint caches results by package path and content, with the absolute
        # paths of the run that filled the cache; a fresh cache keeps them this run's.
        cache = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, cache)
        proc = repo.run_command(
            [
                "golangci-lint",
                "run",
                "--enable-only",
                "forbidigo",
                "--output.json.path=stdout",
                "--show-stats=false",
                "./...",
            ],
            env={"GOLANGCI_LINT_CACHE": str(cache)},
        )
        self.assert_exit(proc, 1)
        got = set()
        for r in parse_golangci_json(proc.stdout):
            m = IDENTIFIER.search(r.message)
            got.add((r.path, r.line, m.group(1) if m else r.message))
        self.assertEqual(got, expected(), proc.stdout + proc.stderr)
