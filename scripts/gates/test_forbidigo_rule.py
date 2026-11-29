r"""Tests for the forbidigo rule in .golangci.yml: no Go SDK test reads a switch.

The rule lists one `forbid` entry per identifier, and the test reads those entries
from .golangci.yml line by line. golangci-lint config verify, the pinned tool's own
schema check, must accept the file, which refuses a key in another letter case such
as `Pattern`. Every line that is not a comment and mentions `pattern`, in any letter
case, must be exactly `- pattern: '<pattern>'`, so an entry in any other YAML
spelling (double-quoted, unquoted, with a trailing comment, with `msg` first, as a
flow mapping, or with a capitalized key) fails the test instead of passing unread.
It accepts the pattern in exactly two shapes: `^pkg\.Name$`, one identifier, and
`^pkg\..+$`, every identifier of a package; it refuses every other pattern, such as
a regular-expression alternative. Every entry must have a planted read, and every
planted read must be an entry. The one limit is a key spelled with an escape, such as
"patt\x65rn", which a line does not show: only deliberately dodging the test gets
past it.

The test then checks that golangci-lint is the version scripts/gates/go-tools.sh
pins, and runs it, with this repository's own .golangci.yml, over a throwaway
module that plants those reads where the rule applies and an os.Getenv read where it
does not, and reads its JSON report the way the go-lint gate does.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import re
import shutil
import unittest

from formats import parse_golangci_json
from ratchet_harness import GATES, GateRepo, ProcessTestCase

CONFIG = GATES.parents[1] / ".golangci.yml"

# One read of every identifier a forbid entry names, in an emitter: flag has two,
# since its entry is the whole package. Each forbidden line ends with the identifier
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


ENTRY = re.compile(r"\s*- pattern: '([^']*)'")
ONE = re.compile(r"\^([a-z][a-z0-9/]*)\\\.([A-Z][A-Za-z0-9]*)\$")
PACKAGE = re.compile(r"\^([a-z][a-z0-9/]*)\\\.\.\+\$")


def forbidden(config: str) -> list[str]:
    """Return the identifier each forbid entry of `config` names, `pkg.Name`, or
    `pkg.` for a whole package. Raise ValueError on a pattern of any other shape."""
    out = []
    for line in config.splitlines():
        if line.lstrip().startswith("#") or "pattern" not in line.lower():
            continue
        entry = ENTRY.fullmatch(line)
        if entry is None:
            raise ValueError(
                f"cannot read {line.strip()!r}: a line that mentions pattern must be a forbid"
                " entry written as - pattern: '<pattern>'"
            )
        pat = entry[1]
        if one := ONE.fullmatch(pat):
            out.append(f"{one[1]}.{one[2]}")
        elif package := PACKAGE.fullmatch(pat):
            out.append(f"{package[1]}.")
        else:
            raise ValueError(f"forbid pattern {pat!r} is neither ^pkg\\.Name$ nor ^pkg\\..+$")
    if not out:
        raise ValueError("no forbid entry found")
    return out


def names(entry: str, ident: str) -> bool:
    """Report whether the forbid entry `entry` (as forbidden returns it) names `ident`."""
    return ident == entry or (entry.endswith(".") and ident.startswith(entry))


class ForbidigoRuleTest(ProcessTestCase):
    def test_every_forbid_entry_is_planted_and_every_plant_is_an_entry(self) -> None:
        entries = forbidden(CONFIG.read_text())
        planted = {ident.replace("xos.", "os.") for _, _, ident in expected()}
        for entry in entries:
            self.assertTrue(any(names(entry, p) for p in planted), f"no plant reads {entry}")
        for ident in planted:
            self.assertTrue(any(names(e, ident) for e in entries), f"{ident} is no entry")

    def test_an_entry_in_another_yaml_spelling_is_refused(self) -> None:
        for spelling in (
            '        - pattern: "^os\\.Getenv$"',
            "        - pattern: ^os\\.Getenv$",
            "        - pattern: '^os\\.Getenv$'  # read",
            "        - msg: read\n          pattern: '^os\\.Getenv$'",
            "        - {pattern: '^os\\.Getenv$', msg: read}",
            "        - Pattern: '^os\\.Getenv$'",
        ):
            valid = "        - pattern: '^os\\.Args$'\n"
            with self.subTest(spelling), self.assertRaisesRegex(ValueError, "cannot read"):
                forbidden(valid + spelling + "\n")

    def test_a_pattern_of_another_shape_is_refused(self) -> None:
        for pat in (r"^(os|syscall)\.Environ$", r"^os\.Get.*$", r"os\.Getenv", r"^os\.(Getenv)$"):
            with self.subTest(pat), self.assertRaisesRegex(ValueError, "is neither"):
                forbidden(f"        - pattern: '{pat}'\n")

    def test_the_config_passes_the_linters_own_schema_check(self) -> None:
        repo = GateRepo(self.tempdir())
        repo.copy("go-tools.sh", "tool-helper.sh")
        self.assert_exit(repo.run_command(["bash", "scripts/gates/go-tools.sh", "check"]), 0)
        verify = ["golangci-lint", "config", "verify", "--config", str(CONFIG)]
        self.assert_exit(repo.run_command(verify), 0)

    def test_every_switch_read_in_a_sdk_test_is_reported_and_nothing_else(self) -> None:
        repo = GateRepo(self.tempdir())
        repo.copy("go-tools.sh", "tool-helper.sh")
        self.assert_exit(repo.run_command(["bash", "scripts/gates/go-tools.sh", "check"]), 0)
        shutil.copy(CONFIG, repo.root / ".golangci.yml")
        for path, src in PLANTED.items():
            repo.write(path, src, stage=False)
        # golangci-lint caches results by package path and content, with the absolute
        # paths of the run that filled the cache; a fresh cache keeps them this run's.
        cache = self.tempdir()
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


if __name__ == "__main__":
    unittest.main()
