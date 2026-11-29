"""Tests for the forbidigo rule in .golangci.yml: no Go SDK test reads a switch.

The rule's entries hold only a pattern, so forbidigo names the pattern that matched in
every report. The planted module, the findings forbidigo must report on it and the
negatives, reads in files the rule does not apply to, are one fixture,
sdk/go/internal/vectorio/testdata/forbidigo-plants.json. These tests check that
golangci-lint is the version scripts/gates/go-tools.sh pins, and that
golangci-lint config verify, the tool's own schema check, accepts .golangci.yml and
refuses a key in another letter case. They run the pinned golangci-lint with this
repository's .golangci.yml over the planted module, reading its JSON report the way the
go-lint gate does, and require exactly the fixture's findings, each with its pattern;
then over the negatives copied to paths the rule applies to, and require each of them.
A Go test beside the fixture, forbidigo_rule_test.go, requires the patterns the
findings name to be exactly the forbid entries.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import json
import re
import shutil
import unittest

from formats import parse_golangci_json
from ratchet_harness import GateRepo, ProcessTestCase, replace_once
from scope import REPO_ROOT

CONFIG = REPO_ROOT / ".golangci.yml"
PLANTS = json.loads(
    (REPO_ROOT / "sdk/go/internal/vectorio/testdata/forbidigo-plants.json").read_text()
)
REPORT = re.compile(r"use of `([^`]+)` forbidden by pattern `([^`]+)`")
VERIFY = ["golangci-lint", "config", "verify", "--config"]


def expected(reads: list[dict[str, object]], path: str = "path") -> list[tuple[object, ...]]:
    """Return the fixture's reads as sorted (path, line, reported, pattern) tuples."""
    return sorted((r[path], r["line"], r["reported"], r["pattern"]) for r in reads)


class ForbidigoRuleTest(ProcessTestCase):
    def pinned_repo(self) -> GateRepo:
        """Return a throwaway repository, once golangci-lint is the version go-tools.sh pins."""
        repo = GateRepo(self.tempdir())
        repo.copy("go-tools.sh", "tool-helper.sh")
        self.assert_exit(repo.run_command(["bash", "scripts/gates/go-tools.sh", "check"]), 0)
        return repo

    def lint(self, files: dict[str, str]) -> list[tuple[object, ...]]:
        """Run the pinned golangci-lint with this repository's .golangci.yml over `files`,
        and return what forbidigo reports as sorted (path, line, read, pattern) tuples:
        counted lists, not sets, so a duplicated fixture read fails a comparison."""
        repo = self.pinned_repo()
        shutil.copy(CONFIG, repo.root / ".golangci.yml")
        for path, src in files.items():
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
        out = []
        for r in parse_golangci_json(proc.stdout):
            m = REPORT.search(r.message)
            out.append((r.path, r.line, *(m.groups() if m else (r.message, ""))))
        return sorted(out)

    def test_config_verify_accepts_the_config_and_refuses_a_capitalized_key(self) -> None:
        repo = self.pinned_repo()
        self.assert_exit(repo.run_command([*VERIFY, str(CONFIG)]), 0)
        bad = replace_once(
            CONFIG.read_text(), "- pattern: '^os\\.Args$'", "- Pattern: '^os\\.Args$'"
        )
        repo.write("bad.golangci.yml", bad, stage=False)
        proc = repo.run_command([*VERIFY, "bad.golangci.yml"])
        self.assert_exit(proc, 3, "additional properties 'Pattern' not allowed")

    def test_every_planted_read_is_reported_with_its_pattern_and_nothing_else(self) -> None:
        self.assertEqual(self.lint(PLANTS["files"]), expected(PLANTS["findings"]))

    def test_every_negative_is_reported_once_it_sits_where_the_rule_applies(self) -> None:
        files = {"go.mod": PLANTS["files"]["go.mod"]}
        files |= {n["in_scope"]: PLANTS["files"][n["path"]] for n in PLANTS["negatives"]}
        self.assertEqual(self.lint(files), expected(PLANTS["negatives"], path="in_scope"))


if __name__ == "__main__":
    unittest.main()
