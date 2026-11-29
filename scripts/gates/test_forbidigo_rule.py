"""Tests for the forbidigo rule in .golangci.yml: no Go SDK test reads a switch.

The rule's planted module and the findings forbidigo must report on it are one fixture,
sdk/go/internal/vectorio/testdata/forbidigo-plants.json. A Go test beside it,
forbidigo_rule_test.go, reads .golangci.yml with a YAML library and requires a forbid
entry for every planted read and a planted read for every entry, working out what each
finding reads from the planted source. These tests check that golangci-lint is the
version scripts/gates/go-tools.sh pins, that golangci-lint config verify, the tool's
own schema check, accepts .golangci.yml and
refuses a key in another letter case, and that the pinned golangci-lint, run with this
repository's .golangci.yml over the planted module, reports exactly the fixture's
findings, reading its JSON report the way the go-lint gate does.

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
IDENTIFIER = re.compile(r"use of `([^`]+)` forbidden")
VERIFY = ["golangci-lint", "config", "verify", "--config"]


class ForbidigoRuleTest(ProcessTestCase):
    def pinned_repo(self) -> GateRepo:
        """Return a throwaway repository, once golangci-lint is the version go-tools.sh pins."""
        repo = GateRepo(self.tempdir())
        repo.copy("go-tools.sh", "tool-helper.sh")
        self.assert_exit(repo.run_command(["bash", "scripts/gates/go-tools.sh", "check"]), 0)
        return repo

    def test_config_verify_accepts_the_config_and_refuses_a_capitalized_key(self) -> None:
        repo = self.pinned_repo()
        self.assert_exit(repo.run_command([*VERIFY, str(CONFIG)]), 0)
        bad = replace_once(
            CONFIG.read_text(), "- pattern: '^os\\.Args$'", "- Pattern: '^os\\.Args$'"
        )
        repo.write("bad.golangci.yml", bad, stage=False)
        proc = repo.run_command([*VERIFY, "bad.golangci.yml"])
        self.assert_exit(proc, 3, "additional properties 'Pattern' not allowed")

    def test_every_planted_switch_read_is_reported_and_nothing_else(self) -> None:
        repo = self.pinned_repo()
        shutil.copy(CONFIG, repo.root / ".golangci.yml")
        for path, src in PLANTS["files"].items():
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
        # Counted lists, not sets: a duplicated fixture finding fails the comparison.
        got = sorted(
            (r.path, r.line or 0, m.group(1) if (m := IDENTIFIER.search(r.message)) else r.message)
            for r in parse_golangci_json(proc.stdout)
        )
        want = sorted((f["path"], f["line"], f["reported"]) for f in PLANTS["findings"])
        self.assertEqual(got, want, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
