"""Tests that run the TypeScript SDK API gate, gate-api-ts.sh, with API Extractor against
a planted release.

Each test builds a throwaway repository with a TypeScript SDK of two entry points and
a generated types package (api_harness.TsTestCase), commits a release and tags it,
changes the tree after it, and runs the gate script.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import json
import unittest

from api_harness import TsTestCase

HASHURL = "sdk/ts/api/hashurl.api.md: [removed]"
STALE = (
    "[report-differs] the committed API report is missing or differs from the code: run "
    "`python3 scripts/gates/api_diff.py ts --update` and commit sdk/ts/api"
)
WIRE = 'export const ProtocolVersion = "{v}";\n'
# The manifest version constant beside it; the version test sets both.
VERSIONS = '\n/** The manifest layout version. */\nexport const WellKnownManifestVersion = "{v}";\n'
LATER_TS = "\n/** Added by the second release. */\nexport const Later = 1;\n"
# Two interfaces of one entry point, which a member moves between.
MOVED = (
    "\n/** The first. */\nexport interface First {{\n\tname: string;\n{a}}}\n"
    "\n/** The second. */\nexport interface Second {{\n\tname: string;\n{b}}}\n"
)
# A type ./hashurl exports, and four that ./wire's API names and no entry point
# exports: Middle and the value `limits` directly, Inner and Base through Middle.
SHARED = "\n/** Exported by ./hashurl. */\nexport interface Shared {\n\tn: number;\n}\n"
HIDDEN = (
    'import type { GenType } from "../../../gen/ts/wire/schemas.ts";\n'
    'import type { Shared } from "./hashurl.ts";\n'
    'import { makeThing } from "./thing.ts";\n\n'
    "interface Inner {\n\tvalue: number;\n}\n\n"
    "interface Base {\n\tbase: number;\n}\n\n"
    "interface Middle extends Base {\n\tinner: Inner;\n\tshared: Shared;\n}\n\n"
    "/** Names Middle. */\nexport function reveal(m: Middle): Middle {\n\treturn m;\n}\n\n"
    "const limits = { most: { n: 3 } };\n\n"
    "/** Names limits. */\nexport type Limits = typeof limits.most;\n\n"
    '/** Its type is written import("./thing.ts").Hidden. */\nexport const thing = makeThing();\n\n'
    "/** An exported namespace, whose member is in the report. */\n"
    "export namespace NS {\n\texport interface Member {\n\t\tm: number;\n\t}\n}\n\n"
    "/** Names NS.Member. */\nexport function member(m: NS.Member): NS.Member {\n\treturn m;\n}\n\n"
    "/** Names a generated type. */\n"
    "export function generated(g: GenType): GenType {\n\treturn g;\n}\n"
)
# A type named like the global Request, which API Extractor renames in the report, and
# a type that sorts before it; `method` moves between them.
METHOD = "\tmethod: string;\n"
RENAMED_TS = (
    "{queue}\n/** Named like the Fetch API's Request. */\nexport interface Request {{\n"
    "\turl: string;\n{method}}}\n"
)
QUEUE = "\n/** Sorts before Request. */\nexport interface Queue {{\n\tother: number;\n{method}}}\n"
# Two types of a module that is no entry point, and ./wire's API, which names both.
ELSEWHERE = (
    "/** Exported as Bar. */\nexport interface Foo {\n\tf: number;\n}\n\n"
    "/** Named like the Fetch API's Request. */\nexport interface Request {\n\tr: number;\n}\n"
)
NAMES_ELSEWHERE = (
    '\nimport type { Foo, Request } from "./foo.ts";\n\n'
    "/** Names Foo and Request. */\nexport function both(f: Foo, r: Request): Foo {\n"
    "\treturn r.r > 0 ? f : f;\n}\n"
)
# A module that declares Limit and a Limit_2 of its own, and ./wire's API naming Limit_2.
LIMITS = (
    "/** Exported by ./hashurl. */\nexport interface Limit {\n\ta: number;\n}\n\n"
    "/** Exported by no entry point. */\nexport interface Limit_2 {\n\tb: number;\n}\n"
)
NAMES_LIMIT_2 = (
    '\nimport type { Limit_2 } from "./limits.ts";\n\n'
    "/** Names Limit_2. */\nexport function limit(l: Limit_2): Limit_2 {\n\treturn l;\n}\n"
)
# What ./wire's API names and no entry point exports, in ./wire itself.
FORGOTTEN_IN_WIRE = ("Base", "Inner", "Middle", "limits")
# A module that no entry point is, whose exported type ./wire's API names.
THING = (
    "/** Exported by no entry point. */\nexport interface Hidden {\n\th: number;\n}\n\n"
    "/** Returns a Hidden. */\nexport function makeThing(): Hidden {\n\treturn { h: 1 };\n}\n"
)


class TsGateTest(TsTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.plant("old", "ts")
        self.write_wire("")

    def test_a_removal_a_rename_and_a_changed_signature_fail_and_an_alias_passes(self) -> None:
        self.tag()
        self.plant("new", "ts")
        self.update()
        self.ts_gate()
        self.assert_reported(*PLANTED_TS)

    def test_each_hand_written_entry_point_of_both_manifests_has_a_report(self) -> None:
        reports = self.repo.root / "sdk/ts/api"
        written = sorted(p.relative_to(reports).as_posix() for p in reports.rglob("*.api.md"))
        expected = ["extra/kind.api.md", "hashurl.api.md", "wire.api.md", "wire/base.api.md"]
        self.assertEqual(written, expected)

    def test_a_committed_report_that_differs_from_the_code_or_is_missing_fails(self) -> None:
        self.tag()
        hashurl = self.repo.root / "sdk/ts/src/hashurl.ts"
        self.repo.write("sdk/ts/src/hashurl.ts", hashurl.read_text() + LATER_TS)
        self.repo.git("rm", "-q", "sdk/ts/api/wire.api.md")
        self.ts_gate()
        self.assert_reported(
            f"sdk/ts/api/hashurl.api.md: {STALE}", f"sdk/ts/api/wire.api.md: {STALE}"
        )

    def test_a_committed_report_that_differs_only_in_whitespace_fails(self) -> None:
        # API Extractor's own report check ignores whitespace; the comparison with the
        # release reads the committed lines, so a reflowed one would hide a member.
        self.tag()
        report = self.repo.root / "sdk/ts/api/hashurl.api.md"
        text = report.read_text()
        joined = text.replace("// (undocumented)\n    dropped", "// (undocumented) dropped", 1)
        self.assertNotEqual(joined, text)
        self.repo.write("sdk/ts/api/hashurl.api.md", joined)
        self.ts_gate()
        self.assert_reported(f"sdk/ts/api/hashurl.api.md: {STALE}")

    def test_a_committed_report_with_other_line_endings_fails(self) -> None:
        self.tag()
        report = self.repo.root / "sdk/ts/api/hashurl.api.md"
        report.write_bytes(report.read_bytes().replace(b"\n", b"\r\n"))
        self.ts_gate()
        self.assert_reported(f"sdk/ts/api/hashurl.api.md: {STALE}")

    def test_a_const_enum_is_read_as_the_declaration_it_is(self) -> None:
        self.tag()
        self.write_wire("\n/** A const enum. */\nexport const enum Color {\n\tRed = 0,\n}\n")
        self.assert_passes(self.ts_gate())

    def test_a_type_the_api_names_and_no_entry_point_exports_fails(self) -> None:
        self.tag()
        hashurl = self.repo.root / "sdk/ts/src/hashurl.ts"
        self.repo.write("sdk/ts/src/hashurl.ts", hashurl.read_text() + SHARED)
        self.repo.write("sdk/ts/src/thing.ts", THING)
        self.write_wire(HIDDEN)
        self.ts_gate()
        why = "is named by this entry point's API, and no entry point exports it"
        forgotten = "sdk/ts/api/wire.api.md: [forgotten-export]"
        self.assert_reported(
            *(f"{forgotten} {name} (sdk/ts/src/wire.ts) {why}" for name in FORGOTTEN_IN_WIRE),
            f"{forgotten} Hidden (sdk/ts/src/thing.ts) {why}",
        )

    def test_a_type_another_entry_point_exports_under_any_name_is_not_forgotten(self) -> None:
        # ./hashurl exports Foo as Bar, and Request, which API Extractor names Request_2
        # in ./wire because it collides with the global; ./wire's API names both.
        self.tag()
        self.repo.write("sdk/ts/src/foo.ts", ELSEWHERE)
        hashurl = self.repo.root / "sdk/ts/src/hashurl.ts"
        reexports = 'export type { Foo as Bar, Request } from "./foo.ts";\n'
        self.repo.write("sdk/ts/src/hashurl.ts", hashurl.read_text() + reexports)
        self.write_wire(NAMES_ELSEWHERE)
        self.assert_passes(self.ts_gate())

    def test_a_declaration_named_like_a_suffixed_one_is_still_forgotten(self) -> None:
        # limits.ts declares Limit, which ./hashurl exports, and Limit_2, which nothing
        # exports: the _2 is its own name, not API Extractor's suffix for Limit.
        self.tag()
        self.repo.write("sdk/ts/src/limits.ts", LIMITS)
        hashurl = self.repo.root / "sdk/ts/src/hashurl.ts"
        self.repo.write(
            "sdk/ts/src/hashurl.ts",
            hashurl.read_text() + 'export type { Limit } from "./limits.ts";\n',
        )
        self.write_wire(NAMES_LIMIT_2)
        self.ts_gate()
        self.assert_reported(
            "sdk/ts/api/wire.api.md: [forgotten-export] Limit_2 (sdk/ts/src/limits.ts) is named "
            "by this entry point's API, and no entry point exports it"
        )

    def test_a_report_no_entry_point_has_fails(self) -> None:
        self.tag()
        self.repo.write("sdk/ts/api/gone.api.md", "## a report\n")
        self.ts_gate()
        self.assert_reported(
            "sdk/ts/api/gone.api.md: [orphaned-report] no entry point has this report"
        )

    def test_before_a_release_carries_reports_those_where_head_left_stand_for_it(self) -> None:
        self.tag_without_reports()
        main = self.commit_reports()
        self.repo.git("checkout", "-q", "-b", "topic")
        self.plant("new", "ts")
        self.update()
        self.ts_gate()
        self.assert_fails(self.proc, "v1.2.1 carries no API reports")
        for base_ref in (("--base-ref", "main"), ("--base-ref=main",)):
            with self.subTest(base_ref=base_ref):
                self.ts_gate(*base_ref)
                self.assert_reported(*PLANTED_TS)
                self.assert_compared_with(main)

    def test_a_merged_side_history_does_not_choose_the_reports_compared_with(self) -> None:
        self.tag_without_reports()
        self.repo.git("checkout", "-q", "-b", "side")
        self.plant("new", "ts")
        # Its reports lack what main's have.
        self.commit_reports()
        self.repo.git("checkout", "-q", "main")
        self.repo.git("checkout", "-q", "side", "--", "sdk/ts/src")
        self.repo.git("checkout", "-q", "v1.2.1", "--", "sdk/ts/src")
        main = self.commit_reports()
        self.repo.git("checkout", "-q", "-b", "topic")
        self.repo.git("merge", "-q", "-X", "theirs", "--no-edit", "side")
        self.ts_gate("--base-ref", "main")
        self.assert_reported(*PLANTED_TS)
        self.assert_compared_with(main)

    def test_a_change_is_not_compared_with_the_first_reports(self) -> None:
        # main's first reports hold Later, and those the change left with do not.
        self.tag_without_reports()
        self.write_wire(LATER_TS)
        self.assertIn("Later", self.wire_report(self.commit_reports()))
        self.write_wire("")
        newest = self.commit_reports()
        self.repo.git("checkout", "-q", "-b", "topic")
        self.assert_passes(self.ts_gate("--base-ref", "main"))
        self.assert_compared_with(newest)

    def test_a_change_behind_main_is_compared_with_the_reports_where_it_left(self) -> None:
        self.tag_without_reports()
        left = self.commit_reports()
        self.repo.git("branch", "topic")
        self.write_wire(LATER_TS)
        self.assertIn("Later", self.wire_report(self.commit_reports()))
        self.repo.git("checkout", "-q", "topic")
        self.assert_passes(self.ts_gate("--base-ref", "main"))
        self.assert_compared_with(left)

    def test_a_release_run_compares_with_the_first_reports(self) -> None:
        # The break is on main, so the tagged commit's own reports lack what it removed.
        self.tag_without_reports()
        first = self.commit_reports()
        self.plant("new", "ts")
        self.commit_reports()
        self.release_gate()
        self.assert_reported(*PLANTED_TS)
        self.assertIn("against v1.2.1", self.proc.stderr)
        self.assert_compared_with(first)

    def test_a_release_run_accepts_what_was_added_to_the_first_reports(self) -> None:
        self.tag_without_reports()
        first = self.commit_reports()
        self.write_wire(LATER_TS)
        self.commit_reports()
        self.assert_passes(self.release_gate())
        self.assert_compared_with(first)

    def test_a_merged_branch_s_own_reports_are_not_the_first_ones(self) -> None:
        # The branch that brought the reports had Later in them at first.
        self.tag_without_reports()
        self.repo.git("checkout", "-q", "-b", "side")
        self.write_wire(LATER_TS)
        self.assertIn("Later", self.wire_report(self.commit_reports()))
        self.write_wire("")
        self.commit_reports()
        self.repo.git("checkout", "-q", "main")
        self.repo.git("merge", "-q", "--no-ff", "--no-edit", "side")
        merge = self.repo.head()
        # Nor on the branch itself, once main has all of it.
        self.repo.git("checkout", "-q", "side")
        self.assert_passes(self.ts_gate("--base-ref", "main", commit=False))
        self.assert_compared_with(merge)
        self.repo.git("checkout", "-q", "main")
        self.assert_passes(self.release_gate())
        self.assert_compared_with(merge)

    def test_with_no_reports_to_stand_for_the_release_nothing_is_compared(self) -> None:
        self.tag_without_reports()
        self.repo.branch_off_main("main after the release, still without reports")
        self.update()
        for commit, why in (
            (False, "no commit on the first-parent history of main changed sdk/ts/api"),
            (True, "where HEAD left main, carries no API reports"),
        ):
            with self.subTest(commit=commit):
                self.assert_passes(self.ts_gate("--base-ref", "main", commit=commit))
                self.assertIn(f"{why}, so the reports are not compared\n", self.proc.stderr)

    def assert_compared_with(self, commit: str) -> None:
        """Assert the last run compared the reports with those of `commit`."""
        self.assertIn(f"comparing the reports with those of {commit[:12]}\n", self.proc.stderr)

    def test_the_newest_release_carrying_reports_is_compared(self) -> None:
        self.tag("v1.2.1")
        self.write_wire(LATER_TS)
        self.tag("v1.3.0")
        self.repo.git("tag", "docs-1")
        self.write_wire("")
        self.ts_gate()
        self.assert_reported(
            "sdk/ts/api/wire.api.md: [removed] `export const Later = 1;` is no longer declared"
        )
        self.assertIn("against v1.3.0", self.proc.stderr)

    def test_a_release_report_git_cannot_read_is_refused(self) -> None:
        self.tag()
        self.plant("new", "ts")
        self.update()
        self.repo.commit("the change")
        blob = self.repo.git("rev-parse", "v1.2.1:sdk/ts/api/hashurl.api.md").strip()
        (self.repo.root / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        self.ts_gate()
        self.assert_fails(self.proc, "failed with exit code 3")
        refused = "api_diff: sdk/ts/api/hashurl.api.md at v1.2.1 cannot be read as an API report"
        self.assertIn(refused, self.proc.stderr)

    def test_a_declaration_api_extractor_renames_keeps_its_members(self) -> None:
        # Request collides with the global, so the report declares `interface Request_2`
        # without `export` and exports it on a line of its own.
        self.write_wire(RENAMED_TS.format(queue="", method=METHOD))
        self.assertIn("export { Request_2 as Request }", self.wire_report())
        self.tag()
        self.write_wire(RENAMED_TS.format(queue=QUEUE.format(method=""), method=METHOD))
        self.assert_passes(self.ts_gate())
        self.write_wire(RENAMED_TS.format(queue=QUEUE.format(method=METHOD), method=""))
        self.ts_gate()
        self.assert_reported(
            "sdk/ts/api/wire.api.md: [removed] `method: string;` is no longer declared in `Request`"
        )

    def test_a_report_api_extractor_cannot_be_read_as_fails(self) -> None:
        # A default export is a declaration form the comparison does not read.
        self.tag()
        self.write_wire(
            "\n/** The default. */\nexport default function d(): number {\n\treturn 1;\n}\n"
        )
        self.ts_gate()
        unread = [line for line in self.reported() if "[report-unparsed]" in line]
        self.assertEqual(len(unread), 1, self.proc.stdout)
        self.assertIn("'default'", unread[0])

    def write_wire(self, declarations: str, version: str = "1.2") -> None:
        """Write ./wire with the protocol version and `declarations`, and its report."""
        self.write_ts("wire.ts", WIRE.format(v=version) + declarations)

    def write_ts(self, name: str, text: str) -> None:
        """Write sdk/ts/src/`name`, and rewrite the reports, as a developer does."""
        self.repo.write(f"sdk/ts/src/{name}", text)
        self.update()

    def wire_report(self, commit: str = "") -> str:
        """Return ./wire's report in `commit`, or in the index."""
        return self.repo.git("show", f"{commit}:sdk/ts/api/wire.api.md")

    def test_a_member_moved_to_another_declaration_fails(self) -> None:
        self.write_wire(MOVED.format(a="\tkeyid: string;\n", b=""))
        self.tag()
        self.write_wire(MOVED.format(a="", b="\tkeyid: string;\n"))
        self.ts_gate()
        self.assert_reported(
            "sdk/ts/api/wire.api.md: [removed] `keyid: string;` is no longer declared in `First`"
        )

    def test_a_version_constant_may_take_a_new_value_within_its_major(self) -> None:
        self.write_versions("1.2")
        self.tag()
        self.write_versions("1.3")
        self.assert_passes(self.ts_gate())
        for name in ("ProtocolVersion", "WellKnownManifestVersion"):
            self.assertIn(f"./wire.{name} is a version constant", self.proc.stderr)
        self.write_versions("2.0")
        self.ts_gate()
        self.assert_reported(
            *(
                f'sdk/ts/api/wire.api.md: [removed] `export const {name} = "1.2";` is no longer '
                "declared"
                for name in ("ProtocolVersion", "WellKnownManifestVersion")
            )
        )

    def write_versions(self, version: str) -> None:
        """Write ./wire with both version constants at `version`, and its report."""
        self.write_wire(VERSIONS.format(v=version), version)

    def test_a_removed_entry_point_fails_on_each_of_its_declarations(self) -> None:
        self.tag()
        sdk = self.repo.root / "sdk/ts/package.json"
        manifest = json.loads(sdk.read_text())
        del manifest["exports"]["./hashurl"]
        self.repo.write("sdk/ts/package.json", json.dumps(manifest))
        self.update()
        self.ts_gate()
        # Every top-level declaration of the report at the release, the planted ones and
        # the members' declarations alike, is reported.
        at_release = self.repo.git("show", "v1.2.1:sdk/ts/api/hashurl.api.md")
        heads = [line for line in at_release.splitlines() if line.startswith("export ")]
        self.assertGreaterEqual(len(heads), 6)
        for head in heads:
            self.assertIn(f"{HASHURL} `{head}` is no longer declared", self.reported())
        self.assertTrue(all(line.startswith(HASHURL) for line in self.reported()), self.reported())

    def test_a_prerelease_in_the_manifest_is_compared_within_its_major(self) -> None:
        # RELEASING.md writes a prerelease into sdk/ts/package.json in its npm spelling.
        self.tag()
        self.plant("new", "ts")
        self.update()
        self.manifests(ts="1.3.0-beta.1")
        self.ts_gate()
        self.assert_reported(*PLANTED_TS)

    def test_a_major_release_is_not_compared(self) -> None:
        self.tag()
        self.plant("new", "ts")
        self.update()
        self.manifests(ts="2.0.0")
        self.ts_gate()
        self.assert_passes(self.proc)
        self.assertIn("sdk/ts/package.json is at 2.0.0, a major release", self.proc.stderr)

    def test_a_removal_beside_baselined_ones_still_fails(self) -> None:
        self.tag()
        self.plant("new", "ts")
        self.update()
        self.repo.baseline.unlink()
        self.repo.commit("the change")
        self.assert_passes(self.repo.gate("api-ts", "record"))
        planted = (self.repo.root / "sdk/ts/src/hashurl.ts").read_text()
        start = planted.index("/**\n * Kept for callers")
        end = planted.index("/** Added by the change. */")
        self.write_ts("hashurl.ts", planted[:start] + planted[end:])
        self.ts_gate()
        self.assert_reported(
            f"{HASHURL} `export function plantedDeprecated(a: number): number;` is no longer "
            "declared"
        )


PLANTED_TS = (
    f"{HASHURL} `dropped(): number;` is no longer declared in `PlantedClass`",
    f"{HASHURL} `dropped: number;` is no longer declared in `PlantedShape`",
    f"{HASHURL} `export function plantedRemoved(): number;` is no longer declared",
    f"{HASHURL} `export function plantedRenamedOld(): number;` is no longer declared",
    f"{HASHURL} `export function plantedSignature(a: number): number;` is no longer declared",
)


if __name__ == "__main__":
    unittest.main()
