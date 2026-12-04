"""Tests for the forbidigo rule in .golangci.yml: no Go SDK test reads a switch.

The rule's entries hold only a pattern, so forbidigo names the pattern that matched in
every report. The planted module, the findings forbidigo must report on it and the
negatives, reads in files the rule does not apply to, are one fixture,
sdk/go/internal/vectorio/testdata/forbidigo-plants.json. These tests check that
golangci-lint is the version scripts/gates/go-tools.sh pins, and that
golangci-lint config verify, the tool's own schema check, accepts .golangci.yml and
refuses a key in another letter case. They run the pinned golangci-lint over the planted
module as the go-lint gate runs it, with this repository's .golangci.yml and every linter
and formatter it enables, read its JSON report the way the gate does, and require that
forbidigo reports exactly the fixture's findings, each at its line and column with its
pattern; the other reports are left out. Only the config enables forbidigo, so a
.golangci.yml that does not enable it fails these tests. Then they run it with the rule's
exclusion inverted, so the rule applies everywhere it did not, and require exactly the
negatives: a negative in a file the linter never reads is not reported, and fails. What
the Go test beside the fixture checks is stated in its own header, in
forbidigo_rule_test.go.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import json
import re
import unittest

from golangci_formats import parse_golangci_json
from ratchet_harness import GateRepo, ProcessTestCase, replace_once
from scope import REPO_ROOT

CONFIG = (REPO_ROOT / ".golangci.yml").read_text()
PLANTS = json.loads(
    (REPO_ROOT / "sdk/go/internal/vectorio/testdata/forbidigo-plants.json").read_text()
)
REPORT = re.compile(r"use of `([^`]+)` forbidden by pattern `([^`]+)`")
# An entry with a msg is reported with the msg and not the pattern; the msg starts with
# the identifier the pattern names.
MSG_REPORT = re.compile(r'use of `([^`]+)` forbidden because "([A-Za-z0-9.]+): ')
DEPGUARD_REPORT = re.compile(r"import '([^']+)' is not allowed from list '([^']+)'")
HARNESS_EXCLUSION = (
    "      - path: '^sdk/go/internal/harness/'\n        linters:\n          - forbidigo\n"
)
SWITCH_EXCLUSION = re.compile(
    r"      - path: '\^sdk/go/resolvers/\([^\n]*\n        linters:\n          - forbidigo\n"
)


def pattern_of(message: str) -> tuple[str, str]:
    """Return the identifier a forbidigo report names and the forbid pattern that matched."""
    if m := REPORT.search(message):
        return str(m.group(1)), str(m.group(2))
    if m := MSG_REPORT.search(message):
        return str(m.group(1)), "^" + str(m.group(2)).replace(".", "\\.") + "$"
    return message, ""


VERIFY = ["golangci-lint", "config", "verify", "--config"]


def expected(reads: list[dict[str, object]]) -> list[tuple[object, ...]]:
    """Return the fixture's reads as sorted (path, line, column, reported, pattern) tuples."""
    return sorted((r["path"], r["line"], r["column"], r["reported"], r["pattern"]) for r in reads)


class ForbidigoRuleTest(ProcessTestCase):
    # Print the whole difference of a failed comparison, not only its length.
    maxDiff = None

    def pinned_repo(self) -> GateRepo:
        """Return a throwaway repository, once golangci-lint is the version go-tools.sh pins."""
        repo = GateRepo(self.tempdir())
        repo.copy("go-tools.sh", "tool-helper.sh")
        self.assert_exit(repo.run_command(["bash", "scripts/gates/go-tools.sh", "check"]), 0)
        return repo

    def assert_reports(self, config: str, want: list[dict[str, object]]) -> None:
        """Run the pinned golangci-lint with `config` over the planted module, as the
        go-lint gate runs it, and assert that forbidigo reports exactly `want`; the
        reports of the other linters and formatters `config` enables are left out. The
        reports and the fixture's reads are compared as counted lists, not sets, so each
        report needs a read of its own: a read the tool reports twice, under two
        patterns, needs two."""
        repo = self.pinned_repo()
        repo.write(".golangci.yml", config, stage=False)
        for path, src in PLANTS["files"].items():
            repo.write(path, src, stage=False)
        # golangci-lint caches results by package path and content, with the absolute
        # paths of the run that filled the cache; a fresh cache keeps them this run's.
        cache = self.tempdir()
        proc = repo.run_command(
            [
                "golangci-lint",
                "run",
                "--output.json.path=stdout",
                "--show-stats=false",
                "./...",
            ],
            env={"GOLANGCI_LINT_CACHE": str(cache)},
        )
        self.assert_exit(proc, 1)
        reports = parse_golangci_json(proc.stdout)
        # The gate's parser keeps no column, so the column comes from the issue it read,
        # once the parser has checked the report.
        issues = json.loads(proc.stdout)["Issues"]
        got = []
        for r, issue in zip(reports, issues, strict=True):
            if r.rule != "forbidigo":
                continue
            column = issue["Pos"]["Column"]
            got.append((r.path, r.line, column, *pattern_of(r.message)))
        self.assertEqual(sorted(got), expected(want), proc.stdout + proc.stderr)

    def test_config_verify_accepts_the_config_and_refuses_a_capitalized_key(self) -> None:
        repo = self.pinned_repo()
        repo.write(".golangci.yml", CONFIG, stage=False)
        self.assert_exit(repo.run_command([*VERIFY, ".golangci.yml"]), 0)
        bad = replace_once(CONFIG, "- pattern: '^os\\.Args$'", "- Pattern: '^os\\.Args$'")
        repo.write("bad.golangci.yml", bad, stage=False)
        proc = repo.run_command([*VERIFY, "bad.golangci.yml"])
        self.assert_exit(proc, 3, "additional properties 'Pattern' not allowed")

    def test_forbidigo_reports_every_planted_read_with_its_pattern_and_nothing_else(self) -> None:
        self.assert_reports(CONFIG, PLANTS["findings"])

    def test_with_the_two_exemptions_removed_their_reads_are_reported_too(self) -> None:
        """The harness's own tests and the tests of the environment switches are left out
        by an exclusion each; without them their planted reads are reported."""
        self.assertIn(HARNESS_EXCLUSION, CONFIG)
        self.assertRegex(CONFIG, SWITCH_EXCLUSION)
        without = SWITCH_EXCLUSION.sub("", CONFIG.replace(HARNESS_EXCLUSION, ""))
        self.assert_reports(without, PLANTS["findings"] + PLANTS["exempt"])

    def test_depguard_reports_exactly_the_production_imports_of_the_harness(self) -> None:
        repo = self.pinned_repo()
        repo.write(".golangci.yml", CONFIG, stage=False)
        for path, src in PLANTS["files"].items():
            repo.write(path, src, stage=False)
        proc = repo.run_command(
            ["golangci-lint", "run", "--output.json.path=stdout", "--show-stats=false", "./..."],
            env={"GOLANGCI_LINT_CACHE": str(self.tempdir())},
        )
        self.assert_exit(proc, 1)
        got = sorted(
            (i["Pos"]["Filename"], i["Pos"]["Line"], i["Pos"]["Column"])
            for i in json.loads(proc.stdout)["Issues"]
            if i["FromLinter"] == "depguard" and DEPGUARD_REPORT.search(i["Text"])
        )
        want = sorted((r["path"], r["line"], r["column"]) for r in PLANTS["depguard"])
        self.assertEqual(got, want, proc.stdout + proc.stderr)

    def test_with_the_exclusion_inverted_exactly_the_negatives_are_reported(self) -> None:
        inverted = replace_once(CONFIG, "- path-except: '^sdk/go/", "- path: '^sdk/go/")
        self.assert_reports(inverted, PLANTS["negatives"])


if __name__ == "__main__":
    unittest.main()
