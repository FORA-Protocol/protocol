"""Tests that run each SDK's API gate with its real tool against a planted release.

Each test builds a throwaway repository, commits a release and tags it, changes the
tree after it, and runs the comparison the way the gate does. Go runs through
gate-api-go.sh, with gorelease reading the release from a file proxy. Python and
TypeScript run their gate's command through ratchet.py, with the gate's format:
their gate scripts first check the toolchain against the SDK's lockfiles, which the
throwaway repository does not hold, so this checkout's installed tools are linked in.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import sys
import unittest

from api_harness import MODULE, GoTestCase, LinkedToolsTestCase, TsTestCase

CORE = "package core\n\n// Kept stays.\nfunc Kept() int { return 1 }\n"
REMOVED = "\n// Removed is removed after the release.\nfunc Removed() int { return 2 }\n"
ADDED = "\n// Added is added after the release.\nfunc Added() int { return 3 }\n"
HELPERS = (
    "package helpers\n\n// ProtocolVersion is the protocol version.\n"
    'const ProtocolVersion = "{v}"\n'
)


class GoGateTest(GoTestCase):
    def test_a_removal_a_rename_and_a_changed_signature_fail_and_an_alias_passes(self) -> None:
        self.plant("old", "go")
        self.tag()
        self.serve_release("v1.2.1")
        self.plant("new", "go")
        self.gate()
        self.assert_reported(
            "sdk/go/core: [incompatible] sdk/go/core.PlantedValue: value changed from "
            '"1.0" to "1.1"',
            "sdk/go/core: [incompatible] sdk/go/core: PlantedConstToVar: changed from const to var",
            "sdk/go/core: [incompatible] sdk/go/core: PlantedRemoved: removed",
            "sdk/go/core: [incompatible] sdk/go/core: PlantedRenamedOld: removed",
            "sdk/go/core: [incompatible] sdk/go/core: PlantedRetyped: changed from untyped string "
            "to string",
            "sdk/go/core: [incompatible] sdk/go/core: PlantedSignature: changed from func(int) int "
            "to func(int, string) int",
            "sdk/go/core: [incompatible] sdk/go/core: PlantedType.Dropped: removed",
        )

    def test_an_addition_passes(self) -> None:
        self.repo.write("sdk/go/core/core.go", CORE)
        self.tag()
        self.serve_release("v1.2.1")
        self.repo.write("sdk/go/core/core.go", CORE + ADDED)
        self.assert_passes(self.gate())

    def test_a_package_that_does_not_build_fails_on_its_errors(self) -> None:
        self.repo.write("sdk/go/core/core.go", CORE)
        self.tag()
        self.serve_release("v1.2.1")
        self.repo.write("sdk/go/core/core.go", CORE + "\nfunc Broken() int { return undefined }\n")
        self.gate()
        self.assert_reported(
            "go.mod: [release] Cannot suggest a release version. Errors were found.",
            "sdk/go/core: [error] sdk/go/core: sdk/go/core/core.go:6:28: undefined: undefined",
        )

    def test_a_release_run_compares_with_the_release_before_the_tag_on_head(self) -> None:
        self.repo.write("sdk/go/core/core.go", CORE + REMOVED)
        self.tag()
        self.serve_release("v1.2.1")
        self.repo.write("sdk/go/core/core.go", CORE)
        self.manifests("1.3.0")
        self.tag("v1.3.0")
        self.serve_release("v1.3.0")
        self.gate(commit=False)
        self.assert_reported("sdk/go/core: [incompatible] sdk/go/core: Removed: removed")
        self.assertIn("against v1.2.1", self.proc.stderr)

    def test_a_version_constant_may_take_a_new_value_within_its_major(self) -> None:
        self.repo.write("sdk/go/helpers/helpers.go", HELPERS.format(v="1.2"))
        self.tag()
        self.serve_release("v1.2.1")
        self.repo.write("sdk/go/helpers/helpers.go", HELPERS.format(v="1.3"))
        self.assert_passes(self.gate())
        self.assertIn("sdk/go/helpers.ProtocolVersion is a version constant", self.proc.stderr)
        self.repo.write("sdk/go/helpers/helpers.go", HELPERS.format(v="2.0"))
        self.gate()
        self.assert_reported(
            "sdk/go/helpers: [incompatible] sdk/go/helpers.ProtocolVersion: value changed from "
            '"1.2" to "2.0"'
        )

    def test_a_major_release_is_not_compared_when_the_module_path_names_its_major(self) -> None:
        self.repo.write("sdk/go/core/core.go", CORE + REMOVED)
        self.tag()
        self.serve_release("v1.2.1")
        self.repo.write("sdk/go/core/core.go", CORE)
        self.manifests("2.0.0")
        self.repo.write("go.mod", f"module {MODULE}/v2\n\ngo 1.26\n")
        self.assert_passes(self.gate())
        self.assertIn("a major release after v1.2.1", self.proc.stderr)

    def test_a_major_release_on_the_old_module_path_is_refused(self) -> None:
        self.repo.write("sdk/go/core/core.go", CORE)
        self.tag()
        self.serve_release("v1.2.1")
        self.manifests("2.0.0")
        self.gate()
        self.assert_reported(
            "go.mod: [release] v2.0.0 is not a valid semantic version for this release. The "
            "module path does not end with the major version suffix /v2, which is required for "
            "major versions v2 or greater."
        )

    def test_without_a_release_tag_the_gate_refuses_with_that_reason(self) -> None:
        self.repo.write("sdk/go/core/core.go", CORE)
        self.repo.commit("no release yet")
        self.assert_fails(self.gate(), "no release tag (vX.Y.Z) is merged into HEAD")


class PythonGateTest(LinkedToolsTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.repo.write("sdk/python/fora_sdk/__init__.py", "")

    def test_a_removal_a_rename_and_a_changed_signature_fail_and_an_alias_passes(self) -> None:
        self.plant("old", "python")
        self.tag()
        self.plant("new", "python")
        self.ratchet("griffe", "python", self.venv_path())
        planted = "sdk/python/fora_sdk/zz_api_planted.py: [incompatible]"
        self.assert_reported(
            f"{planted} PlantedClass.dropped: Public object was removed",
            f"{planted} planted_removed: Public object was removed",
            f"{planted} planted_renamed_old: Public object was removed",
            f"{planted} planted_signature(b): Parameter was added as required",
        )

    def test_griffe_compares_no_annotations_so_a_type_only_change_passes(self) -> None:
        self.repo.write("sdk/python/fora_sdk/typed.py", "def f(a: int) -> int:\n    return a\n")
        self.tag()
        self.repo.write("sdk/python/fora_sdk/typed.py", "def f(a: str) -> str:\n    return a\n")
        self.ratchet("griffe", "python", self.venv_path())
        self.assert_passes(self.proc)

    def test_without_git_the_comparison_is_refused(self) -> None:
        self.tag()
        argv = [sys.executable, "scripts/gates/api_diff.py", "python"]
        proc = self.repo.run_command(argv, {"PATH": str(self.repo.root / "no-tools")})
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertIn("api_diff: cannot run git", proc.stderr)

    def test_a_major_release_is_not_compared(self) -> None:
        self.plant("old", "python")
        self.tag()
        self.plant("new", "python")
        self.manifests("2.0.0")
        self.ratchet("griffe", "python", self.venv_path())
        self.assert_passes(self.proc)
        self.assertIn("sdk/python/pyproject.toml is at 2.0.0, a major release", self.proc.stderr)


HASHURL = "sdk/ts/api/hashurl.api.md: [removed]"
WIRE = 'export const ProtocolVersion = "{v}";\n'


class TsGateTest(TsTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.plant("old", "ts")
        self.repo.write("sdk/ts/src/wire.ts", WIRE.format(v="1.2"))
        self.update()

    def test_a_removal_a_rename_and_a_changed_signature_fail_and_an_alias_passes(self) -> None:
        self.tag()
        self.plant("new", "ts")
        self.update()
        self.ratchet("api-extractor", "ts")
        self.assert_reported(*PLANTED_TS)

    def test_a_committed_report_that_differs_from_the_code_fails(self) -> None:
        self.tag()
        self.repo.write(
            "sdk/ts/src/hashurl.ts", "export function only(): number {\n\treturn 1;\n}\n"
        )
        self.ratchet("api-extractor", "ts")
        self.assertIn(
            "sdk/ts/api/hashurl.api.md: [console-api-report-not-copied] the committed API report",
            self.proc.stdout,
        )

    def test_a_report_no_entry_point_has_fails(self) -> None:
        self.tag()
        self.repo.write("sdk/ts/api/gone.api.md", "## a report\n")
        self.ratchet("api-extractor", "ts")
        self.assert_reported(
            "sdk/ts/api/gone.api.md: [orphaned-report] no entry point has this report"
        )

    def test_before_a_release_carries_reports_the_first_committed_reports_stand_for_it(
        self,
    ) -> None:
        self.repo.git("rm", "-q", "-r", "-f", "sdk/ts/api")
        self.tag()
        self.update()
        self.repo.commit("the reports")
        self.plant("new", "ts")
        self.update()
        self.ratchet("api-extractor", "ts")
        self.assert_reported(*PLANTED_TS)

    def test_a_version_constant_may_take_a_new_value_within_its_major(self) -> None:
        self.tag()
        self.repo.write("sdk/ts/src/wire.ts", WIRE.format(v="1.3"))
        self.update()
        self.ratchet("api-extractor", "ts")
        self.assert_passes(self.proc)
        self.repo.write("sdk/ts/src/wire.ts", WIRE.format(v="2.0"))
        self.update()
        self.ratchet("api-extractor", "ts")
        self.assert_reported(
            'sdk/ts/api/wire.api.md: [removed] `export const ProtocolVersion = "1.2";` is no '
            "longer declared"
        )

    def test_a_major_release_is_not_compared(self) -> None:
        self.tag()
        self.plant("new", "ts")
        self.update()
        self.manifests("2.0.0")
        self.ratchet("api-extractor", "ts")
        self.assert_passes(self.proc)

    def test_a_removal_beside_baselined_ones_still_fails(self) -> None:
        self.tag()
        self.plant("new", "ts")
        self.update()
        self.repo.commit("the change")
        argv = ["python3", "scripts/gates/ratchet.py", "record", "--format", "api-extractor"]
        argv += ["--baseline", str(self.repo.baseline), "--"]
        recorded = self.repo.run_command([*argv, "python3", "scripts/gates/api_diff.py", "ts"])
        self.assert_passes(recorded)
        planted = (self.repo.root / "sdk/ts/src/hashurl.ts").read_text()
        start = planted.index("/**\n * Kept for callers")
        end = planted.index("/** Added by the change. */")
        self.repo.write("sdk/ts/src/hashurl.ts", planted[:start] + planted[end:])
        self.update()
        self.ratchet("api-extractor", "ts")
        self.assert_reported(
            f"{HASHURL} `export function plantedDeprecated(a: number): number;` is no longer "
            "declared"
        )


PLANTED_TS = (
    f"{HASHURL} `dropped(): number;` is no longer declared",
    f"{HASHURL} `dropped: number;` is no longer declared",
    f"{HASHURL} `export function plantedRemoved(): number;` is no longer declared",
    f"{HASHURL} `export function plantedRenamedOld(): number;` is no longer declared",
    f"{HASHURL} `export function plantedSignature(a: number): number;` is no longer declared",
)


if __name__ == "__main__":
    unittest.main()
