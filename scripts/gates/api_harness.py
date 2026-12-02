"""Shared fixtures for the API gates' tests: a throwaway repository with a release.

An API gate compares the tree with the last release tag, and reads each SDK's
release manifest to tell a major release. An ApiTestCase's repository holds the
manifests at the paths api_diff.SDKS names, and the release tag a test makes. Each
test runs the real tool of its SDK.

The Go and TypeScript tests run their gate script. For Go, the repository is this
module: its go.mod and go.sum and the goapi command's module are copied in, so the
gate builds goapi with its pinned libraries, from the module cache that building it
in the tree fills. For TypeScript, the npm lockfiles the gate's helper checks are
copied in and this checkout's installed packages linked. The Python gate's helper
checks the SDK's environment against sdk/python/uv.lock, which a repository whose
manifest the test writes cannot match, so the Python tests run the format and the
command the gate script passes, read from its words, through ratchet.py.
"""

from __future__ import annotations

import json
import os
from typing import TYPE_CHECKING

from api_diff import GOAPI, SDKS
from ratchet_harness import GATES, RepoTestCase
from scope import run
from toolfiles import declare, declared, words

if TYPE_CHECKING:
    import subprocess

ROOT = GATES.parent.parent
TESTDATA_API = GATES / "testdata" / "api"


def helper_lines(helper: str, command: str) -> list[str]:
    """Return what this checkout's scripts/gates/`helper` prints for `command`."""
    return run([str(GATES / helper), command]).stdout.split()


# The npm package directories node-tools.sh checks, each with its lockfile, and the
# environment the Python tools run from.
NPM_DIRS = helper_lines("node-tools.sh", "dirs")
(VENV,) = helper_lines("python-tools.sh", "venv")


class ApiTestCase(RepoTestCase):
    """A RepoTestCase whose repository has the release manifests and the release tooling."""

    def prepare(self) -> None:
        """Plant nothing: the other gates' samples are not this repository's API."""

    def setUp(self) -> None:
        super().setUp()
        self.from_checkout("scripts/release/version.py")
        self.manifests()

    def manifests(self, version: str = "1.2.1", **sdks: str) -> None:
        """Write each SDK's release manifest (api_diff.SDKS) at `version`, or at the version
        `sdks` names for it (go=, python=, ts=), keeping what a JSON one already holds."""
        for name, sdk in SDKS.items():
            at = sdks.get(name, version)
            if sdk.manifest.endswith(".toml"):
                self.repo.write(sdk.manifest, f'[project]\nversion = "{at}"\n')
                continue
            path = self.repo.root / sdk.manifest
            held = json.loads(path.read_text()) if path.exists() else {}
            self.repo.write(sdk.manifest, json.dumps({**held, "version": at}) + "\n")

    def tag(self, name: str = "v1.2.1") -> None:
        """Commit the tree and tag it `name`."""
        self.repo.commit(f"the release {name}")
        self.repo.git("tag", name)

    def plant(self, side: str, sdk: str) -> None:
        """Write the planted sources of `sdk` under testdata/api/`side` at their paths."""
        self.repo.plant(TESTDATA_API / side, f"sdk/{sdk}/**/*.txt")

    def use_gate(self, name: str) -> None:
        """Copy in gate-`name`.sh and write its baseline, empty, so both are in the
        repository's first commit, where a --base-ref run reads them."""
        self.repo.copy(f"gate-{name}.sh")
        (baseline,) = declared((GATES / f"gate-{name}.sh").read_text()).baselines
        self.repo.baseline = self.repo.root / baseline
        self.repo.write_entries([])

    def from_checkout(self, *paths: str) -> None:
        """Copy each of `paths` from this checkout, keeping its mode, and stage it."""
        self.repo.copy_paths(*paths, stage=True)

    def gate_tool_files(self, name: str) -> list[str]:
        """Return the whole files gate-`name`.sh and its helper pass as tool files."""
        script = f"scripts/gates/gate-{name}.sh"
        found = declare((ROOT / script).read_text(), script, lambda p: (ROOT / p).read_text())
        return sorted(t for t in found.tool_files if "#" not in t)

    def gate(self, name: str, *args: str, commit: bool = True) -> subprocess.CompletedProcess[str]:
        """Commit the change unless `commit` is False, and run gate-`name`.sh with `args`."""
        if commit:
            self.repo.commit("the change")
        self.proc = self.repo.gate(name, *args)
        return self.proc

    def reported(self) -> list[str]:
        """Return the finding lines the last run printed, without their leading spaces."""
        return [line.strip() for line in self.proc.stdout.splitlines() if line.startswith("  ")]

    def assert_reported(self, *findings: str) -> None:
        """Assert the run failed on exactly `findings`, each a printed finding line."""
        self.assert_fails(self.proc, "findings not in the baseline")
        self.assertEqual(sorted(self.reported()), sorted(findings), self.proc.stderr)


class GoTestCase(ApiTestCase):
    """An ApiTestCase with this module's go.mod and goapi, run through gate-api-go.sh.

    The planted packages are packages of this module.
    """

    def setUp(self) -> None:
        super().setUp()
        self.use_gate("api-go")
        self.repo.copy("go-tools.sh", "tool-helper.sh")
        goapi = [t for t in self.gate_tool_files("api-go") if t.startswith(f"{GOAPI}/")]
        self.from_checkout("go.mod", "go.sum", *goapi)

    def move_module(self, suffix: str) -> None:
        """Append `suffix` to the module path, with the go command's own edit."""
        module = json.loads(self.repo.run_command(["go", "mod", "edit", "-json"]).stdout)
        moved = module["Module"]["Path"] + suffix
        edited = self.repo.run_command(["go", "mod", "edit", "-module", moved])
        self.assertEqual(edited.returncode, 0, edited.stderr)

    def go_gate(self, *, commit: bool = True) -> subprocess.CompletedProcess[str]:
        """Commit the change unless `commit` is False, and run gate-api-go.sh."""
        return self.gate("api-go", commit=commit)


class LinkedToolsTestCase(ApiTestCase):
    """An ApiTestCase with this checkout's installed Python environment and npm packages
    linked in."""

    LINKED = (VENV, *(f"{d}/node_modules" for d in NPM_DIRS))

    def setUp(self) -> None:
        super().setUp()
        for linked in self.LINKED:
            target = self.repo.root / linked
            target.parent.mkdir(parents=True, exist_ok=True)
            target.symlink_to(ROOT / linked)
        ignored = "__pycache__/\n" + "".join(f"/{p}\n" for p in self.LINKED)
        self.repo.write(".gitignore", ignored)


class PythonTestCase(LinkedToolsTestCase):
    """A LinkedToolsTestCase with the fora_sdk package, compared as gate-api-python.sh
    compares it."""

    def setUp(self) -> None:
        super().setUp()
        self.repo.write("sdk/python/fora_sdk/__init__.py", "")

    def python_gate(self) -> subprocess.CompletedProcess[str]:
        """Commit the change, and run the format and the command gate-api-python.sh passes
        through ratchet.py, with the SDK's environment first on PATH, as its helper does."""
        self.repo.commit("the change")
        text = (GATES / "gate-api-python.sh").read_text()
        ws = words(text)
        fmt, command = ws[ws.index("exec") + 4], ws[ws.index("--") + 1 :]
        (baseline,) = declared(text).baselines
        self.repo.baseline = self.repo.root / baseline
        if not self.repo.baseline.exists():
            self.repo.write_entries([])
        path = {"PATH": f"{ROOT / VENV / 'bin'}:{os.environ['PATH']}"}
        self.proc = self.repo.ratchet("check", fmt, tool=command, env=path)
        return self.proc


# The entry points of a TsTestCase's TypeScript SDK, and of its generated types
# package: a hand-written one, one that scope.GENERATED lists, and two wildcards, one
# over generated files and one over a hand-written one.
TS_EXPORTS = {"./hashurl": "./src/hashurl.ts", "./wire": "./src/wire.ts"}
GEN_EXPORTS = {
    "./wire/base": "./wire/base.ts",
    "./wire/schemas": "./wire/schemas.ts",
    "./vocab/*": "./vocab/*.ts",
    "./extra/*": "./extra/*.ts",
}
GEN_FILES = {
    "gen/ts/wire/base.ts": "/** Hand-written. */\nexport const base = 1;\n",
    "gen/ts/wire/schemas.ts": (
        "// Code generated by test. DO NOT EDIT.\nexport const schema = 1;\n"
        "export interface GenType {\n\tg: number;\n}\n"
    ),
    "gen/ts/vocab/units.ts": "// Code generated by test. DO NOT EDIT.\nexport const units = 1;\n",
    "gen/ts/extra/kind.ts": "/** Hand-written. */\nexport const kind = 1;\n",
}


class TsTestCase(LinkedToolsTestCase):
    """A LinkedToolsTestCase with a TypeScript SDK of the entry points TS_EXPORTS, and
    the generated types package of GEN_EXPORTS, run through gate-api-ts.sh."""

    def setUp(self) -> None:
        super().setUp()
        self.use_gate("api-ts")
        self.repo.copy("tool-helper.sh", "npm_installed.py")
        # The gate's tools and configs, and each package directory's lockfile, which the
        # helper checks the linked node_modules against.
        self.from_checkout(*self.gate_tool_files("api-ts"))
        self.from_checkout(*(f"{d}/package-lock.json" for d in NPM_DIRS))
        # The SDK's manifest, whose devDependencies name the gate's tools, with the test's
        # entry points.
        manifest = SDKS["ts"].manifest
        sdk = json.loads((ROOT / manifest).read_text())
        self.repo.write(manifest, json.dumps({**sdk, "exports": TS_EXPORTS}))
        self.manifests()
        self.repo.write("gen/ts/package.json", json.dumps({"exports": GEN_EXPORTS}))
        for path, text in GEN_FILES.items():
            self.repo.write(path, text)

    def update(self) -> None:
        """Rewrite sdk/ts/api from the tree, as a developer does, and assert that it worked."""
        proc = self.repo.script("api_diff.py", "ts", "--update")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.repo.git("add", "-A")

    def tag_without_reports(self) -> None:
        """Commit and tag a release that carries no API reports, as v1.2.1 carries none."""
        self.repo.git("rm", "-q", "-r", "-f", "sdk/ts/api")
        self.tag()

    def commit_reports(self) -> str:
        """Commit the tree with its API reports, and return the commit."""
        self.update()
        self.repo.commit("the reports")
        return self.repo.head()

    def ts_gate(self, *args: str, commit: bool = True) -> subprocess.CompletedProcess[str]:
        """Commit the change unless `commit` is False, and run gate-api-ts.sh with `args`."""
        return self.gate("api-ts", *args, commit=commit)

    def release_gate(self) -> subprocess.CompletedProcess[str]:
        """Tag the tree v1.3.0, and run gate-api-ts.sh as the run of a release tagged on
        main does: its --base-ref is the tagged commit (ci-base-ref.sh)."""
        self.manifests("1.3.0")
        self.tag("v1.3.0")
        return self.ts_gate("--base-ref", self.repo.head(), commit=False)
