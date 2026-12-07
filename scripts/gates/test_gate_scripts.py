"""Tests for the gates' shell scripts, run through their command lines.

The scripts under test are the tool helpers (go-tools.sh, python-tools.sh and
node-tools.sh, with their shared tool-helper.sh), tsc-projects.sh and
jscpd-report.sh. Each test copies them into a throwaway repository and runs them
with a PATH that holds only the system tools they use and the stubs the test
writes, so a tool installed on the developer's machine cannot change the outcome.
A stub stands in for golangci-lint, uv, npm, tsc or jscpd: they are external
tools, and these tests are about what the scripts do with their answers.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import TYPE_CHECKING

from script_harness import SYSTEM_TOOLS, ToolRepo, ToolTestCase

if TYPE_CHECKING:
    import subprocess

SCRIPTS = (
    "tool-helper.sh",
    "go-tools.sh",
    "python-tools.sh",
    "node-tools.sh",
    "tsc-projects.sh",
    "jscpd-report.sh",
    "npm_installed.py",
)


class ScriptRepo(ToolRepo):
    """A ToolRepo with the gate shell scripts."""

    def __init__(self, root: Path, tools: tuple[str, ...]) -> None:
        super().__init__(root, tools)
        self.copy(*SCRIPTS)

    def sh(self, script: str, *args: str) -> subprocess.CompletedProcess[str]:
        """Run the copied scripts/gates/`script` with this repository's PATH."""
        return self.run_tool("bash", f"scripts/gates/{script}", *args)


class ScriptTestCase(ToolTestCase):
    TOOLS = SYSTEM_TOOLS
    repo: ScriptRepo

    def make_repo(self, root: Path) -> ScriptRepo:
        return ScriptRepo(root, self.TOOLS)


class GoToolsTest(ScriptTestCase):
    def test_each_module_runs_the_command_in_each_go_module_with_the_worst_exit_code(self) -> None:
        listed = self.repo.sh("go-tools.sh", "modules")
        self.assert_exit(listed, 0)
        modules = listed.stdout.split()
        self.assertEqual(modules[0], ".")
        for module in modules:
            self.repo.write(f"{module}/here", module)
        # Each run appends the module it ran in; the root's run, the first, exits 1 and
        # the others 7, so the highest code is not the first one.
        ran = self.repo.root / "ran"
        command = f'cat here >>"{ran}"; [ "$(cat here)" = . ] && exit 1; exit 7'
        proc = self.repo.sh("go-tools.sh", "each-module", "sh", "-c", command)
        self.assert_exit(proc, 7)
        self.assertEqual(ran.read_text(), "".join(modules))

    def test_a_missing_golangci_lint_is_refused_on_stderr_with_the_install_command(self) -> None:
        proc = self.repo.sh("go-tools.sh", "check")
        self.assert_exit(proc, 1)
        self.assertEqual(proc.stdout, "")
        self.assertEqual(
            proc.stderr,
            "go-tools.sh: golangci-lint is not installed, the Go gates pin 2.12.2. "
            "Install it with: scripts/gates/go-tools.sh install\n",
        )

    def test_another_golangci_lint_version_is_refused(self) -> None:
        self.repo.stub("golangci-lint", "echo 2.11.0")
        proc = self.repo.sh("go-tools.sh", "check")
        self.assert_exit(proc, 1, "golangci-lint is 2.11.0, the Go gates pin 2.12.2")

    def test_the_pinned_version_passes(self) -> None:
        self.repo.stub("golangci-lint", "echo 2.12.2")
        self.assert_exit(self.repo.sh("go-tools.sh", "check"), 0)

    def test_ratchet_runs_no_tool_when_the_check_fails(self) -> None:
        tool = ["--", "sh", "-c", "echo ran >ran.txt"]
        proc = self.repo.sh(
            "go-tools.sh", "ratchet", "scripts/gates/gate-x.sh", "lines", "b.json", *tool
        )
        self.assert_exit(proc, 1, "golangci-lint is not installed")
        self.assertFalse((self.repo.root / "ran.txt").exists())

    def test_the_api_gate_s_ratchet_runs_without_golangci_lint(self) -> None:
        # No golangci-lint is on PATH: the step reaches ratchet.py, which ratchet's
        # check refuses before.
        tool = ["--", "sh", "-c", "exit 0"]
        proc = self.repo.sh(
            "go-tools.sh", "ratchet-api", "scripts/gates/gate-x.sh", "lines", "b.json", *tool
        )
        self.assertNotIn("golangci-lint is not installed", proc.stderr)
        self.assertIn("ratchet.py", proc.stderr)

    def stub_checkmake(self, version: str) -> None:
        """Stub checkmake, and a go command that reads `version` from its binary."""
        self.repo.stub("checkmake", "exit 0")
        built = f"\\tmod\\tgithub.com/checkmake/checkmake\\t{version}\\th1:x\\n"
        self.repo.stub("go", f'printf "{built}"')

    def make_ratchet(self, *command: str) -> subprocess.CompletedProcess[str]:
        ratchet = ("ratchet-make", "scripts/gates/gate-x.sh", "lines", "b.json", *command)
        tool = ["--", "sh", "-c", 'echo "$@" >ran.txt', "checkmake"]
        return self.repo.sh("go-tools.sh", *ratchet, *tool)

    def test_a_missing_or_other_checkmake_is_refused_before_the_tool_runs(self) -> None:
        pins = "the Make gate pins 0.3.2. Install it with: scripts/gates/go-tools.sh install"
        self.assert_exit(self.make_ratchet(), 1, f"checkmake is not installed, {pins}")
        self.stub_checkmake("v0.3.1")
        self.assert_exit(self.make_ratchet(), 1, f"checkmake is 0.3.1, {pins}")
        self.assertFalse((self.repo.root / "ran.txt").exists())

    def test_ratchet_make_appends_the_make_files_and_refuses_to_run_with_none(self) -> None:
        self.stub_checkmake("v0.3.2")
        self.assert_exit(self.make_ratchet(), 1, "go-tools.sh: scope.py listed no Make file")
        self.assertFalse((self.repo.root / "ran.txt").exists())
        self.repo.write("Makefile", "all:\n")
        self.repo.write("a/b.mk", "x:\n")
        self.repo.write("scripts/gates/gate-x.sh", "exec scripts/gates/go-tools.sh\n")
        self.assert_exit(self.make_ratchet("record"), 0)
        self.assertEqual((self.repo.root / "ran.txt").read_text(), "Makefile a/b.mk\n")

    def test_ratchet_without_its_arguments_is_a_usage_error(self) -> None:
        self.repo.stub("golangci-lint", "echo 2.12.2")
        proc = self.repo.sh("go-tools.sh", "ratchet", "scripts/gates/gate-x.sh", "lines")
        self.assert_exit(proc, 2, "usage: ")

    def test_ratchet_passes_the_gate_script_to_ratchet_py(self) -> None:
        # ratchet.py refuses --base-ref without --gate, and with --gate it treats a
        # gate script that main does not have as a new gate. So the run passes only
        # if the helper handed the gate path on.
        self.repo.stub("golangci-lint", "echo 2.12.2")
        gate = "scripts/gates/gate-x.sh"
        self.repo.branch_off_main("main without the gate")
        self.repo.write(
            gate,
            'exec scripts/gates/go-tools.sh ratchet "$0" lines scripts/gates/baselines/x.json '
            '"$@" -- python3 -c pass\n',
        )
        tool = ["--", "python3", "-c", "pass"]
        ratchet = ("ratchet", gate, "lines", "scripts/gates/baselines/x.json")
        self.assert_exit(self.repo.sh("go-tools.sh", *ratchet, "record", *tool), 0)
        proc = self.repo.sh("go-tools.sh", *ratchet, "--base-ref", "main", *tool)
        self.assert_exit(proc, 0)


class PythonToolsTest(ScriptTestCase):
    def test_a_missing_uv_is_refused_with_the_uv_installer(self) -> None:
        proc = self.repo.sh("python-tools.sh", "check")
        self.assert_exit(proc, 1)
        self.assertEqual(
            proc.stderr,
            "python-tools.sh: uv is not installed. Install it with: the uv installer, "
            "https://docs.astral.sh/uv/getting-started/installation/\n",
        )

    def test_an_environment_that_differs_from_the_lock_is_refused_with_uvs_reason(
        self,
    ) -> None:
        self.repo.stub(
            "uv",
            'echo "$*" >uv-args.txt\n'
            'echo " - ruff==0.17.3" >&2\n'
            'echo " + ruff==0.17.4" >&2\n'
            "exit 1",
        )
        proc = self.repo.sh("python-tools.sh", "check")
        self.assert_exit(
            proc,
            1,
            " - ruff==0.17.3\n + ruff==0.17.4\n",
            "python-tools.sh: sdk/python/.venv does not match sdk/python/uv.lock. "
            "Install it with: scripts/gates/python-tools.sh install",
        )
        args = (self.repo.root / "uv-args.txt").read_text().split()
        self.assertEqual(args[:4], ["sync", "--project", "sdk/python", "--locked"])
        self.assertIn("--check", args)
        self.assertIn("gates", args)

    def test_an_environment_that_matches_the_lock_passes(self) -> None:
        self.repo.stub("uv", "exit 0")
        self.assert_exit(self.repo.sh("python-tools.sh", "check"), 0)


class NodeToolsTest(ScriptTestCase):
    def test_a_missing_npm_is_refused(self) -> None:
        proc = self.repo.sh("node-tools.sh", "check")
        self.assert_exit(
            proc, 1, "node-tools.sh: npm is not installed. Install it with: Node.js 22"
        )

    def test_a_package_directory_not_installed_is_refused_with_the_one_install_command(
        self,
    ) -> None:
        self.repo.stub("npm", "exit 0")
        for pkg in ("sdk/ts", "gen/ts", "scripts/sdk-types", "website", "scripts/gates"):
            self.repo.write(f"{pkg}/package-lock.json", json.dumps({"packages": {"": {}}}))
        proc = self.repo.sh("node-tools.sh", "check")
        self.assert_exit(
            proc,
            1,
            "sdk/ts",
            "scripts/gates",
            "node-tools.sh: the gates' npm packages do not match their lockfiles. "
            "Install it with: scripts/gates/node-tools.sh install",
        )
        self.assertEqual(proc.stdout, "")

    def test_check_with_a_directory_checks_only_that_directory(self) -> None:
        self.repo.stub("npm", "exit 0")
        for pkg in ("sdk/ts", "scripts/gates"):
            self.repo.write(f"{pkg}/package-lock.json", json.dumps({"packages": {"": {}}}))
        proc = self.repo.sh("node-tools.sh", "check", "scripts/gates")
        self.assert_exit(proc, 1, "scripts/gates")
        self.assertNotIn("sdk/ts", proc.stderr)

    def test_check_refuses_a_directory_the_gates_do_not_install(self) -> None:
        proc = self.repo.sh("node-tools.sh", "check", "docs")
        self.assert_exit(proc, 2, "node-tools.sh: docs is not a package directory of the gates")


# What `tsc --showConfig` prints for a project that checks JavaScript under strict.
STRICT_JS = '{"compilerOptions": {"strict": true, "allowJs": true, "checkJs": true}}'


class TscProjectsTest(ScriptTestCase):
    """tsc-projects.sh against a stub tsc whose exit and output each test sets."""

    def stub_tsc(self, body: str, config: str = STRICT_JS) -> None:
        """Stub tsc: print `config` for --showConfig, and run `body` otherwise."""
        self.repo.stub(
            "tsc", f"[ \"$3\" = --showConfig ] && {{ echo '{config}'; exit 0; }}\n{body}"
        )

    def fake_tsc(self, code: int, *, diagnostic: bool) -> None:
        line = 'echo "a.ts(1,1): error TS2322: no."' if diagnostic else ":"
        self.stub_tsc(f'echo "$2" >>projects.txt\n{line}\nexit {code}')

    def projects_run(self) -> list[str]:
        return (self.repo.root / "projects.txt").read_text().split()

    def test_a_clean_run_exits_0(self) -> None:
        self.fake_tsc(0, diagnostic=False)
        proc = self.repo.sh("tsc-projects.sh", "tsc", "p1", "p2")
        self.assert_exit(proc, 0)
        self.assertEqual(self.projects_run(), ["p1", "p2"])

    def test_diagnostics_are_printed_and_the_exit_code_is_forwarded(self) -> None:
        # Both projects report the same diagnostic, which is one finding.
        self.fake_tsc(2, diagnostic=True)
        proc = self.repo.sh("tsc-projects.sh", "tsc", "p1", "p2")
        self.assert_exit(proc, 2)
        self.assertEqual(proc.stdout, "a.ts(1,1): error TS2322: no.\n")
        self.assertEqual(self.projects_run(), ["p1", "p2"])

    def test_a_diagnostic_is_printed_once_with_its_elaboration(self) -> None:
        # p1 and p2 both check a.mjs. Its first diagnostic is the same in both; the
        # second has the same first line and another elaboration, so it differs.
        same = r"a.mjs(1,1): error TS2345: e.\n  Type x is not y."
        self.stub_tsc(
            f'printf "{same}\\n"\n'
            '[ "$2" = p1 ] && { printf "a.mjs(2,1): error TS2322: f.\\n  One.\\n"; exit 2; }\n'
            'printf "a.mjs(2,1): error TS2322: f.\\n  Two.\\nb.mjs(3,1): error TS7006: g.\\n"\n'
            "exit 2",
        )
        proc = self.repo.sh("tsc-projects.sh", "tsc", "p1", "p2")
        self.assert_exit(proc, 2)
        self.assertEqual(
            proc.stdout.splitlines(),
            [
                "a.mjs(1,1): error TS2345: e.",
                "  Type x is not y.",
                "a.mjs(2,1): error TS2322: f.",
                "  One.",
                "a.mjs(2,1): error TS2322: f.",
                "  Two.",
                "b.mjs(3,1): error TS7006: g.",
            ],
        )

    def test_diagnostics_that_cannot_be_printed_stop_with_exit_3(self) -> None:
        # A python3 that fails on the printing step, and runs every other step.
        real = (self.repo.bin / "python3").resolve()
        (self.repo.bin / "python3").unlink()
        self.repo.stub("python3", f'case "$2" in *blocks*) exit 1;; esac\nexec {real} "$@"')
        self.fake_tsc(2, diagnostic=True)
        proc = self.repo.sh("tsc-projects.sh", "tsc", "p1")
        self.assert_exit(proc, 3, "could not print the diagnostics of p1")

    def test_a_crash_with_no_diagnostic_stops_with_exit_3(self) -> None:
        for code in (1, 2, 127):
            with self.subTest(code=code):
                (self.repo.root / "projects.txt").unlink(missing_ok=True)
                self.fake_tsc(code, diagnostic=False)
                proc = self.repo.sh("tsc-projects.sh", "tsc", "p1", "p2")
                self.assert_exit(
                    proc,
                    3,
                    f"tsc exited {code} on p1 and reported no diagnostic, "
                    "so it did not check the project",
                )
                self.assertEqual(self.projects_run(), ["p1"])

    def test_a_crash_after_a_project_with_findings_does_not_read_as_found(self) -> None:
        # p1 reports a diagnostic and exits 2, then p2 crashes with exit 2 and no
        # diagnostic. The output holds a diagnostic, so an exit of 2 would pass the
        # tsc format as a run that found something.
        self.stub_tsc(
            '[ "$2" = p1 ] && { echo "a.ts(1,1): error TS2322: no."; exit 2; }\nexit 2',
        )
        proc = self.repo.sh("tsc-projects.sh", "tsc", "p1", "p2")
        self.assert_exit(proc, 3, "tsc exited 2 on p2 and reported no diagnostic")

    def test_an_import_that_does_not_resolve_stops_with_exit_3(self) -> None:
        # tsc reports the import and exits 2 with a diagnostic, as for any finding;
        # the module it could not find is read as any, so the run did not check the
        # project as written.
        for code, line in (
            ("TS2307", "Cannot find module 'pkg' or its corresponding type declarations."),
            ("TS7016", "Could not find a declaration file for module 'pkg'."),
        ):
            with self.subTest(code=code):
                (self.repo.root / "projects.txt").unlink(missing_ok=True)
                diagnostic = f"a.mjs(1,20): error {code}: {line}"
                self.stub_tsc(f'echo "$2" >>projects.txt\necho "{diagnostic}"\nexit 2')
                proc = self.repo.sh("tsc-projects.sh", "tsc", "p1", "p2")
                self.assert_exit(proc, 3, diagnostic, "an import in p1 does not resolve")
                self.assertEqual(self.projects_run(), ["p1"])

    def test_a_project_that_checks_javascript_without_noimplicitany_is_refused(self) -> None:
        # Without noImplicitAny, tsc reports no TS7016 for an untyped import and reads
        # it as any, so the run would not check what the code does with it.
        for config in (
            '{"compilerOptions": {"checkJs": true}}',
            '{"compilerOptions": {"allowJs": true, "strict": true, "noImplicitAny": false}}',
            "not the JSON --showConfig prints",
        ):
            with self.subTest(config=config):
                (self.repo.root / "projects.txt").unlink(missing_ok=True)
                self.stub_tsc('echo "$2" >>projects.txt\nexit 0', config)
                proc = self.repo.sh("tsc-projects.sh", "tsc", "p1", "p2")
                self.assert_exit(proc, 3, "p1 checks JavaScript (allowJs or checkJs) but does not")
                self.assertFalse((self.repo.root / "projects.txt").exists())

    def test_noimplicitany_set_directly_or_through_strict_passes(self) -> None:
        for config in (
            '{"compilerOptions": {"allowJs": true, "strict": true}}',
            '{"compilerOptions": {"checkJs": true, "strict": false, "noImplicitAny": true}}',
            '{"compilerOptions": {"strict": false}}',
            '{"compilerOptions": {}}',
        ):
            with self.subTest(config=config):
                self.stub_tsc("exit 0", config)
                self.assert_exit(self.repo.sh("tsc-projects.sh", "tsc", "p1"), 0)

    def test_the_highest_code_of_the_projects_is_forwarded(self) -> None:
        self.stub_tsc(
            'echo "x.ts(1,1): error TS1: e."\n[ "$2" = p1 ] && exit 2\nexit 1',
        )
        self.assert_exit(self.repo.sh("tsc-projects.sh", "tsc", "p1", "p2"), 2)

    def test_a_crash_fails_the_tsc_format_of_the_ratchet(self) -> None:
        self.fake_tsc(1, diagnostic=False)
        proc = self.repo.run_command(
            [
                str(self.repo.bin / "python3"),
                "scripts/gates/ratchet.py",
                "--format",
                "tsc",
                "--baseline",
                "b.json",
                "--",
                str(self.repo.bin / "bash"),
                "scripts/gates/tsc-projects.sh",
                "tsc",
                "p1",
            ],
            env={"PATH": str(self.repo.bin)},
        )
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("did not check the project", proc.stderr)

    def test_no_project_is_a_usage_error(self) -> None:
        self.assert_exit(self.repo.sh("tsc-projects.sh", "tsc"), 2, "usage: ")


class JscpdReportTest(ScriptTestCase):
    """jscpd-report.sh against a stub jscpd that writes a report, or none."""

    def setUp(self) -> None:
        super().setUp()
        # Two tracked hand-written files, and an untracked copy of one of them.
        self.repo.write("pkg/a.go", "package pkg\n")
        self.repo.write("tools/b.py", "B = 1\n")
        self.repo.write("pkg/untracked.go", "package pkg\n", stage=False)

    def fake_jscpd(self, code: int, report: str | None) -> None:
        write = (
            f"cat >\"$out/jscpd-report.json\" <<'EOF'\n{report}\nEOF" if report is not None else ":"
        )
        # The stub reads the --output directory from its arguments, as jscpd does,
        # and records the arguments that are not options: the files it is given.
        self.repo.stub(
            "jscpd",
            ': >files.txt\nout=\nwhile [ $# -gt 0 ]; do case "$1" in\n'
            "  --output) out=$2; shift ;;\n  --config|--reporters) shift ;;\n"
            '  --*) ;;\n  *) echo "$1" >>files.txt ;;\nesac; shift; done\n'
            f'echo "$out" >outdir.txt\n{write}\nexit {code}',
        )

    def test_jscpd_reads_exactly_the_tracked_hand_written_files(self) -> None:
        self.fake_jscpd(0, "{}")
        self.assert_exit(self.repo.sh("jscpd-report.sh", "jscpd"), 0)
        given = (self.repo.root / "files.txt").read_text().split()
        self.assertEqual(given, ["pkg/a.go", "tools/b.py"])

    def test_a_name_jscpd_would_read_as_a_pattern_is_given_as_its_directory_once(self) -> None:
        self.repo.write("site/pages/[...path].ts", "export {};\n")
        self.repo.write("site/pages/[slug].ts", "export {};\n")
        self.repo.write("site/other.ts", "export {};\n")
        self.fake_jscpd(0, "{}")
        self.assert_exit(self.repo.sh("jscpd-report.sh", "jscpd"), 0)
        given = (self.repo.root / "files.txt").read_text().split()
        self.assertEqual(given, ["pkg/a.go", "site/other.ts", "site/pages/", "tools/b.py"])

    def test_no_tracked_file_exits_2(self) -> None:
        self.repo.git("rm", "-q", "--cached", "pkg/a.go", "tools/b.py")
        self.fake_jscpd(0, "{}")
        proc = self.repo.sh("jscpd-report.sh", "jscpd")
        self.assert_exit(proc, 2, "jscpd-report.sh: scope.py listed no file")

    def test_the_report_is_printed_with_jscpds_exit_code(self) -> None:
        for code in (0, 1):
            with self.subTest(code=code):
                self.fake_jscpd(code, '{"duplicates": []}')
                proc = self.repo.sh("jscpd-report.sh", "jscpd")
                self.assert_exit(proc, code)
                self.assertEqual(proc.stdout, '{"duplicates": []}\n')

    def test_no_report_exits_2_whatever_jscpd_exited(self) -> None:
        for code in (0, 1):
            with self.subTest(code=code):
                self.fake_jscpd(code, None)
                proc = self.repo.sh("jscpd-report.sh", "jscpd")
                self.assert_exit(
                    proc, 2, f"jscpd-report.sh: jscpd exited {code} and wrote no report"
                )
                self.assertEqual(proc.stdout, "")

    def test_the_report_directory_is_removed(self) -> None:
        self.fake_jscpd(0, "{}")
        self.assert_exit(self.repo.sh("jscpd-report.sh", "jscpd"), 0)
        outdir = (self.repo.root / "outdir.txt").read_text().strip()
        self.assertTrue(outdir)
        self.assertFalse(Path(outdir).exists())


if __name__ == "__main__":
    unittest.main()
