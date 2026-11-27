"""Shared fixtures for the API gates' tests: a throwaway repository with a release.

An API gate compares the tree with the last release tag, and reads each SDK's
release manifest to tell a major release. An ApiTestCase's repository holds the
manifests at the paths the release tooling uses, written here literally, and the
release tag a test makes. Each test runs the real tool of its SDK.

For Go, gorelease downloads the release from a module proxy. The repository's
module, example.com/gatetest, is served by a file proxy that `serve_release` writes
from the tagged tree, and the go command runs with a module cache of its own, so a
test needs no network and leaves the developer's cache alone.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING

from ratchet_harness import GATES, RatchetRepo, RepoTestCase

if TYPE_CHECKING:
    import subprocess

MODULE = "example.com/gatetest"
TESTDATA_API = GATES / "testdata" / "api"


def no_findings() -> str:
    return '{\n  "findings": []\n}\n'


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

    def manifests(self, version: str) -> None:
        """Write each SDK's release manifest at `version`: Go's is the root package.json."""
        self.repo.write("package.json", json.dumps({"version": version}) + "\n")
        self.repo.write("sdk/python/pyproject.toml", f'[project]\nversion = "{version}"\n')
        ts = self.repo.root / "sdk/ts/package.json"
        manifest = json.loads(ts.read_text()) if ts.exists() else {"name": "sdk", "exports": {}}
        self.repo.write("sdk/ts/package.json", json.dumps({**manifest, "version": version}))

    def tag(self, name: str = "v1.2.1") -> None:
        """Commit the tree and tag it `name`."""
        self.repo.commit(f"the release {name}")
        self.repo.git("tag", name)

    def plant(self, side: str, sdk: str) -> None:
        """Write the planted sources of `sdk` under testdata/api/`side` at their paths."""
        for source in (TESTDATA_API / side / "sdk" / sdk).rglob("*.txt"):
            rel = source.relative_to(TESTDATA_API / side).with_suffix("").as_posix()
            self.repo.write(rel, source.read_text())

    def ratchet(self, fmt: str, sdk: str, env: dict[str, str] | None = None) -> None:
        """Commit the change, and run the API command of `sdk` through ratchet.py, as its gate does.

        The baseline is empty unless the test wrote one.
        """
        self.repo.commit("the change")
        if not self.repo.baseline.exists():
            self.repo.write_entries([])
        argv = ["python3", "scripts/gates/ratchet.py", "check", "--format", fmt]
        argv += ["--baseline", str(self.repo.baseline), "--"]
        argv += ["python3", "scripts/gates/api_diff.py", sdk]
        self.proc = self.repo.run_command(argv, env)

    def reported(self) -> list[str]:
        """Return the finding lines the last run printed, without their leading spaces."""
        return [line.strip() for line in self.proc.stdout.splitlines() if line.startswith("  ")]

    def assert_reported(self, *findings: str) -> None:
        """Assert the run failed on exactly `findings`, each a printed finding line."""
        self.assert_fails(self.proc, "findings not in the baseline")
        self.assertEqual(sorted(self.reported()), sorted(findings), self.proc.stderr)


class GoTestCase(ApiTestCase):
    """An ApiTestCase with a Go module, run through gate-api-go.sh against a file proxy."""

    def setUp(self) -> None:
        super().setUp()
        self.repo.copy("gate-api-go.sh", "go-tools.sh", "tool-helper.sh")
        self.repo.write("scripts/gates/baselines/api-go.json", no_findings())
        self.repo.write("go.mod", f"module {MODULE}\n\ngo 1.26\n")
        self.proxy = self.repo.root.parent / "proxy"
        self.cache = self.repo.root.parent / "modcache"
        self.addCleanup(self.clean_cache)

    def clean_cache(self) -> None:
        """Make the test's module cache, which the go command writes read-only, removable."""
        for directory, _, _ in os.walk(self.cache):
            Path(directory).chmod(0o755)

    def serve_release(self, version: str, module: str = MODULE) -> None:
        """Serve the Go files of the tree as `module` at `version` from the file proxy."""
        versions = self.proxy / module / "@v"
        versions.mkdir(parents=True, exist_ok=True)
        files = [p for p in self.repo.root.rglob("*") if p.suffix == ".go" or p.name == "go.mod"]
        with zipfile.ZipFile(versions / f"{version}.zip", "w") as archive:
            for path in files:
                rel = path.relative_to(self.repo.root).as_posix()
                archive.write(path, f"{module}@{version}/{rel}")
        (versions / f"{version}.mod").write_text((self.repo.root / "go.mod").read_text())
        info = {"Version": version, "Time": "2026-01-01T00:00:00Z"}
        (versions / f"{version}.info").write_text(json.dumps(info))
        listed = versions / "list"
        known = listed.read_text().split() if listed.exists() else []
        listed.write_text("".join(f"{v}\n" for v in sorted({*known, version})))

    def gate(self, *, commit: bool = True) -> subprocess.CompletedProcess[str]:
        """Commit the change unless `commit` is False, and run gate-api-go.sh.

        The go command reads the file proxy only.
        """
        if commit:
            self.repo.commit("the change")
        env = {
            "GOPROXY": f"file://{self.proxy}",
            "GOSUMDB": "off",
            "GOMODCACHE": str(self.cache),
            "GOFLAGS": "-mod=mod",
            "GOWORK": "off",
        }
        self.proc = self.repo.run_command(["scripts/gates/gate-api-go.sh"], env)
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
