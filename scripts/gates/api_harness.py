"""Shared fixtures for the API gates' tests: a throwaway repository with a release.

An API gate compares the tree with the last release tag, and reads each SDK's
release manifest to tell a major release. An ApiTestCase's repository holds the
manifests at the paths the release tooling uses, written here literally, and the
release tag a test makes. Each test runs the real tool of its SDK.

For Go, the repository is this module: its go.mod and go.sum and the goapi command
are copied in, so the gate builds goapi with the pinned libraries, from the module
cache that building it in the tree fills.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from ratchet_harness import GATES, RatchetRepo, RepoTestCase
from toolfiles import declared

if TYPE_CHECKING:
    import subprocess

TESTDATA_API = GATES / "testdata" / "api"
# The Go API gate's command, which a GoTestCase's repository builds as the tree does.
GOAPI = ("scripts/gates/goapi/main.go", "scripts/gates/goapi/packages.go")


class ApiTestCase(RepoTestCase):
    """A RepoTestCase whose repository has the release manifests and the release tooling."""

    def setUp(self) -> None:
        # No planted sources: the other gates' samples are not this repository's API.
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        self.repo = RatchetRepo(Path(tmp) / "repo")
        release = self.repo.root / "scripts" / "release"
        release.mkdir(parents=True)
        shutil.copy(GATES.parent / "release" / "version.py", release / "version.py")
        self.manifests("1.2.1")

    def manifests(self, version: str = "1.2.1", **sdks: str) -> None:
        """Write each SDK's release manifest at `version`, or at the version `sdks` names
        for it (go=, python=, ts=). Go's is the root package.json."""
        versions = {"go": version, "python": version, "ts": version, **sdks}
        self.repo.write("package.json", json.dumps({"version": versions["go"]}) + "\n")
        pyproject = f'[project]\nversion = "{versions["python"]}"\n'
        self.repo.write("sdk/python/pyproject.toml", pyproject)
        ts = self.repo.root / "sdk/ts/package.json"
        manifest = json.loads(ts.read_text()) if ts.exists() else {"name": "sdk", "exports": {}}
        self.repo.write("sdk/ts/package.json", json.dumps({**manifest, "version": versions["ts"]}))

    def tag(self, name: str = "v1.2.1") -> None:
        """Commit the tree and tag it `name`."""
        self.repo.commit(f"the release {name}")
        self.repo.git("tag", name)

    def plant(self, side: str, sdk: str) -> None:
        """Write the planted sources of `sdk` under testdata/api/`side` at their paths."""
        for source in (TESTDATA_API / side / "sdk" / sdk).rglob("*.txt"):
            rel = source.relative_to(TESTDATA_API / side).with_suffix("").as_posix()
            self.repo.write(rel, source.read_text())

    def ratchet(self, fmt: str, sdk: str, env: dict[str, str] | None = None, *args: str) -> None:
        """Commit the change, and run the API command of `sdk` through ratchet.py, as its gate does.

        The baseline is empty unless the test wrote one.
        """
        self.repo.commit("the change")
        if not self.repo.baseline.exists():
            self.repo.write_entries([])
        argv = ["python3", "scripts/gates/ratchet.py", "check", "--format", fmt]
        argv += ["--baseline", str(self.repo.baseline), "--"]
        argv += ["python3", "scripts/gates/api_diff.py", sdk, *args]
        self.proc = self.repo.run_command(argv, env)

    def reported(self) -> list[str]:
        """Return the finding lines the last run printed, without their leading spaces."""
        return [line.strip() for line in self.proc.stdout.splitlines() if line.startswith("  ")]

    def assert_reported(self, *findings: str) -> None:
        """Assert the run failed on exactly `findings`, each a printed finding line."""
        self.assert_fails(self.proc, "findings not in the baseline")
        self.assertEqual(sorted(self.reported()), sorted(findings), self.proc.stderr)


class GoTestCase(ApiTestCase):
    """An ApiTestCase with this module's go.mod and goapi, run through gate-api-go.sh.

    The repository is a copy of this module's go.mod, go.sum and the goapi command,
    so the gate builds the command with the pinned libraries from the module cache,
    as it does in the tree, and the planted packages are packages of this module.
    """

    def setUp(self) -> None:
        super().setUp()
        self.repo.copy("gate-api-go.sh", "go-tools.sh", "tool-helper.sh")
        (baseline,) = declared((GATES / "gate-api-go.sh").read_text()).baselines
        self.repo.baseline = self.repo.root / baseline
        self.repo.write_entries([])
        root = GATES.parent.parent
        for name in ("go.mod", "go.sum", *GOAPI):
            self.repo.write(name, (root / name).read_text())

    def move_module(self, suffix: str) -> None:
        """Append `suffix` to the module path, with the go command's own edit."""
        module = json.loads(self.repo.run_command(["go", "mod", "edit", "-json"]).stdout)
        moved = module["Module"]["Path"] + suffix
        self.assertEqual(
            self.repo.run_command(["go", "mod", "edit", "-module", moved]).returncode, 0
        )

    def gate(self, *, commit: bool = True) -> subprocess.CompletedProcess[str]:
        """Commit the change unless `commit` is False, and run gate-api-go.sh."""
        if commit:
            self.repo.commit("the change")
        self.proc = self.repo.gate("api-go")
        return self.proc


class LinkedToolsTestCase(ApiTestCase):
    """An ApiTestCase with this checkout's installed Python and npm tools linked in."""

    LINKED = ("sdk/python/.venv", "sdk/ts/node_modules", "scripts/gates/node_modules")

    def setUp(self) -> None:
        super().setUp()
        for linked in self.LINKED:
            target = self.repo.root / linked
            target.parent.mkdir(parents=True, exist_ok=True)
            target.symlink_to(GATES.parent.parent / linked)
        ignored = "__pycache__/\n" + "".join(f"/{p}\n" for p in self.LINKED)
        self.repo.write(".gitignore", ignored)

    def venv_path(self) -> dict[str, str]:
        """Return an environment with this checkout's sdk/python/.venv/bin first on PATH."""
        bin_dir = GATES.parent.parent / "sdk/python/.venv/bin"
        return {"PATH": f"{bin_dir}:{os.environ['PATH']}"}


# The entry points of a TsTestCase's TypeScript SDK.
TS_EXPORTS = {"./hashurl": "./src/hashurl.ts", "./wire": "./src/wire.ts"}


class TsTestCase(LinkedToolsTestCase):
    """A LinkedToolsTestCase with a TypeScript SDK of the entry points TS_EXPORTS."""

    def setUp(self) -> None:
        super().setUp()
        self.repo.copy("api-extractor.mjs")
        root = GATES.parent.parent
        for config in ("tsconfig.strict.json", "sdk/ts/tsconfig.json"):
            self.repo.write(config, (root / config).read_text())
        self.repo.write("gen/ts/package.json", json.dumps({"exports": {}}))
        manifest = {"name": "sdk", "version": "1.2.1", "exports": TS_EXPORTS}
        self.repo.write("sdk/ts/package.json", json.dumps(manifest))

    def update(self) -> None:
        """Rewrite sdk/ts/api from the tree, as a developer does, and assert that it worked."""
        proc = self.repo.script("api_diff.py", "ts", "--update")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.repo.git("add", "-A")
