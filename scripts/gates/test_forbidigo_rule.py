r"""Tests for the forbidigo rule in .golangci.yml: no Go SDK test reads a switch.

The rule lists one `forbid` entry per identifier, and the test reads them from
.golangci.yml. The `forbid:` block may hold only two forms of line, apart from
comments: an entry, `- pattern: '<pattern>'`, and its message, `msg: <message>`.
Any other line in it (another YAML spelling, another key such as `pkg`, a merge key,
an alias, a key written with an escape) fails the test; a line outside the block
can only become an entry through an alias or a merge key in it, which fail too.
golangci-lint config verify, the pinned tool's own schema check, must also
accept the file. The pattern itself must be `^pkg\.Name$`, one identifier, or
`^pkg\..+$`, every identifier of a package; any other pattern, such as a
regular-expression alternative, fails. Every entry must have a planted read, and
every planted read must be an entry.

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
MESSAGE = re.compile(r"\s*msg: \S.*")
BLOCK = re.compile(r"( *)forbid:")
ONE = re.compile(r"\^([a-z][a-z0-9/]*)\\\.([A-Z][A-Za-z0-9]*)\$")
PACKAGE = re.compile(r"\^([a-z][a-z0-9/]*)\\\.\.\+\$")


def block(config: str) -> list[str]:
    """Return the lines of the one `forbid:` block of `config`. Raise ValueError when
    there is not exactly one, or when a line in it is neither an entry nor a message."""
    lines = config.splitlines()
    heads = [i for i, line in enumerate(lines) if BLOCK.fullmatch(line)]
    if len(heads) != 1:
        raise ValueError(f"want one forbid: block, found {len(heads)}")
    indent = len(lines[heads[0]]) - len(lines[heads[0]].lstrip())
    out = []
    for line in lines[heads[0] + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not (ENTRY.fullmatch(line) or MESSAGE.fullmatch(line)):
            raise ValueError(
                f"cannot read {line.strip()!r} in the forbid block: it holds only"
                " - pattern: '<pattern>' and msg: lines"
            )
        out.append(line)
    return out


def forbidden(config: str) -> list[str]:
    """Return the identifier each forbid entry of `config` names, `pkg.Name`, or
    `pkg.` for a whole package. Raise ValueError on a forbid block the test cannot
    read or a pattern of any other shape."""
    out = []
    for line in block(config):
        entry = ENTRY.fullmatch(line)
        if entry is None:
            continue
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


def snippet(*lines: str) -> str:
    """Return a forbid block holding one valid entry and `lines`."""
    head = "      forbid:\n        - pattern: '^os\\.Args$'\n          msg: m\n"
    return head + "".join(line + "\n" for line in lines)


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

    def pinned_repo(self) -> GateRepo:
        """Return a throwaway repository, once golangci-lint is the version go-tools.sh pins."""
        repo = GateRepo(self.tempdir())
        repo.copy("go-tools.sh", "tool-helper.sh")
        self.assert_exit(repo.run_command(["bash", "scripts/gates/go-tools.sh", "check"]), 0)
        return repo

    def test_a_line_the_test_cannot_read_is_refused(self) -> None:
        for line in (
            '        - pattern: "^os\\.Getenv$"',
            "        - pattern: ^os\\.Getenv$",
            "        - pattern: '^os\\.Getenv$'  # read",
            "        - msg: read\n          pattern: '^os\\.Getenv$'",
            "        - {pattern: '^os\\.Getenv$', msg: read}",
            "        - Pattern: '^os\\.Getenv$'",
            "        - pkg: '^syscall$'",
            "          pkg: '^syscall$'",
            "        - <<: *base",
            "        - *entry",
            "        - \"patt\\x65rn\": '^os\\.Getenv$'",
        ):
            with self.subTest(line), self.assertRaisesRegex(ValueError, "cannot read"):
                forbidden(snippet(line))

    def test_a_pattern_of_another_shape_is_refused(self) -> None:
        for pat in (r"^(os|syscall)\.Environ$", r"^os\.Get.*$", r"os\.Getenv", r"^os\.(Getenv)$"):
            with self.subTest(pat), self.assertRaisesRegex(ValueError, "is neither"):
                forbidden(snippet(f"        - pattern: '{pat}'"))

    def test_the_config_passes_the_linters_own_schema_check_and_a_bad_key_does_not(self) -> None:
        repo = self.pinned_repo()
        verify = ["golangci-lint", "config", "verify", "--config"]
        self.assert_exit(repo.run_command([*verify, str(CONFIG)]), 0)
        bad = CONFIG.read_text().replace("- pattern: '^os\\.Args$'", "- Pattern: '^os\\.Args$'", 1)
        self.assertNotEqual(bad, CONFIG.read_text())
        repo.write("bad.golangci.yml", bad, stage=False)
        proc = repo.run_command([*verify, "bad.golangci.yml"])
        self.assertNotEqual(proc.returncode, 0, "config verify accepted a Pattern key")

    def test_every_switch_read_in_a_sdk_test_is_reported_and_nothing_else(self) -> None:
        repo = self.pinned_repo()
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
