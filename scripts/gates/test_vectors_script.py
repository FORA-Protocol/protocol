"""Tests for scripts/vectors.sh, the command that regenerates the conformance corpora.

Each test copies the script into a throwaway tree with two corpus files, on a PATH
that holds only the system tools the script uses and a stub `go`. The stub stands in
for corpusgen and the Go emitters: on each call it writes the .got files the test's
scenario names and exits as the emitters would, and it logs every call, so a test
can assert the commands the script ran.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING

from ratchet_harness import ToolRepo

if TYPE_CHECKING:
    import subprocess

SCRIPT = Path(__file__).resolve().parents[1] / "vectors.sh"
CORPORA = ("sdk/go/a/testdata/a-vectors.json", "sdk/go/b/testdata/b-vectors.json")
TOOLS = ("bash", "cat", "dirname", "find", "rm")

# The commands vectors.sh runs, in order: corpusgen, the run that writes the .got
# files, and the last run, which adds the conformance tests.
CALLS = [
    "run ./conformance/corpusgen",
    "test -count=1 ./sdk/go/...",
    "test -count=1 ./sdk/go/... ./conformance/...",
]

# The stub `go`. It logs its calls in calls.log and reads its scenario from
# scenario.json: for call n (from 1), the .got files to write and the exit code.
# A call the scenario does not list writes nothing and exits 0. "drift" makes every
# test call write a new rendering of the first corpus and fail, as a
# non-deterministic emitter would.
STUB = """import json, pathlib, sys
root = pathlib.Path.cwd()
log = root / "calls.log"
calls = log.read_text().splitlines() if log.exists() else []
calls.append(" ".join(sys.argv[1:]))
log.write_text("\\n".join(calls) + "\\n")
n = len(calls)
scenario = json.loads((root / "scenario.json").read_text())
if scenario == "drift":
    if sys.argv[1] == "test":
        (root / "{first}.got").write_text(f"rendering {{n}}\\n")
        sys.exit(1)
    sys.exit(0)
step = scenario.get(str(n), {{"gots": [], "exit": 0}})
for path in step["gots"]:
    (root / (path + ".got")).write_text(f"fresh {{path}}\\n")
sys.exit(step["exit"])"""


class VectorsScriptTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        self.repo = ToolRepo(Path(tmp), TOOLS)
        self.root = self.repo.root
        shutil.copy2(SCRIPT, self.root / "scripts" / "vectors.sh")
        for path in CORPORA:
            self.repo.write(path, "stale\n")
        self.repo.stub("go", STUB.format(first=CORPORA[0]), interpreter=sys.executable)

    def run_script(self, scenario: object) -> subprocess.CompletedProcess[str]:
        (self.root / "scenario.json").write_text(json.dumps(scenario))
        return self.repo.run_tool("bash", "scripts/vectors.sh")

    def calls(self) -> list[str]:
        return (self.root / "calls.log").read_text().splitlines()

    def assert_exit(self, proc: subprocess.CompletedProcess[str], code: int, *texts: str) -> None:
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        for text in texts:
            self.assertIn(text, proc.stdout + proc.stderr)

    def test_every_stale_corpus_is_replaced_from_one_run(self) -> None:
        proc = self.run_script({"2": {"gots": list(CORPORA), "exit": 1}})
        self.assert_exit(proc, 0, "2 emitter corpus file(s) were updated")
        for path in CORPORA:
            self.assertEqual((self.root / path).read_text(), f"fresh {path}\n")
            self.assertFalse((self.root / f"{path}.got").exists())
        self.assertEqual(self.calls(), CALLS)

    def test_a_rendering_left_by_an_earlier_run_is_removed_and_not_moved(self) -> None:
        self.repo.write(f"{CORPORA[0]}.got", "an earlier rendering\n", stage=False)
        # A .got file beside anything but a JSON corpus is not an emitter's rendering,
        # so the script neither removes it nor moves it over the file beside it.
        self.repo.write("sdk/go/a/source.go", "package a\n")
        proc = self.run_script({"2": {"gots": ["sdk/go/a/source.go"], "exit": 0}})
        self.assert_exit(proc, 0, "0 emitter corpus file(s) were updated")
        self.assertEqual((self.root / CORPORA[0]).read_text(), "stale\n")
        self.assertFalse((self.root / f"{CORPORA[0]}.got").exists())
        self.assertEqual((self.root / "sdk/go/a/source.go").read_text(), "package a\n")
        self.assertTrue((self.root / "sdk/go/a/source.go.got").exists())
        self.assertEqual(self.calls(), CALLS)

    def test_an_emitter_that_renders_something_new_every_run_stops_the_script(self) -> None:
        proc = self.run_script("drift")
        self.assert_exit(proc, 1, "non-deterministic", f"{CORPORA[0]}.got")
        self.assertTrue((self.root / f"{CORPORA[0]}.got").exists())
        self.assertEqual(self.calls(), CALLS)

    def test_a_last_run_that_fails_without_a_stale_corpus_fails_the_script(self) -> None:
        proc = self.run_script({"3": {"gots": [], "exit": 1}})
        self.assert_exit(proc, 1, "fix that failure first")
        for path in CORPORA:
            self.assertEqual((self.root / path).read_text(), "stale\n")

    def test_a_failing_corpusgen_stops_the_script(self) -> None:
        proc = self.run_script({"1": {"gots": [], "exit": 1}})
        self.assert_exit(proc, 1)
        self.assertEqual(self.calls(), CALLS[:1])


if __name__ == "__main__":
    unittest.main()
