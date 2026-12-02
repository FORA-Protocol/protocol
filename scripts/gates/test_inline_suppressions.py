"""Tests for inline_suppressions.py, run through its command line.

Each test copies the gate modules into a throwaway git repository, writes and
stages source files, and reads the rows the script prints. The markers are
assembled from parts, so this file holds no suppression of its own.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING

from inline_suppressions import KINDS
from ratchet_harness import GATES, RatchetRepo
from scope import LANGUAGES
from suppression_harness import (
    ASTRO_FORMS,
    CAST,
    FENCE,
    GO_FORMS,
    HASH,
    JSCPD,
    JSCPD_FORMS,
    NO_TYPE_CHECK,
    NOLINT,
    NOQA,
    PYTHON_FORMS,
    SLASHES,
    TS,
    TS_FORMS,
    TS_IGNORE,
    TS_NOCHECK,
    TYPE_IGNORE,
    SuppressionsTestCase,
    add_comment_readers,
    counted,
    languages_read_by,
)

if TYPE_CHECKING:
    import subprocess


class InlineSuppressionsTest(SuppressionsTestCase):
    def test_each_pattern_has_a_planted_form(self) -> None:
        planted = {
            "go": GO_FORMS,
            "python": PYTHON_FORMS,
            "typescript": TS_FORMS,
            "javascript": TS_FORMS,
            "astro": ASTRO_FORMS,
            "shell": [],
        }
        self.assertEqual(set(planted), set(KINDS))
        for language, forms in planted.items():
            for form in KINDS[language]:
                texts = [counted(text) for text, kind in forms if kind == form.kind]
                self.assertTrue(any(form.pattern.search(t) for t in texts), f"{language} {form}")

    def test_each_go_form_is_found_with_its_line(self) -> None:
        self.assert_files({"sdk/go/a.go": GO_FORMS})

    def test_each_python_form_is_found_with_its_line(self) -> None:
        self.assert_files({"sdk/python/b.py": PYTHON_FORMS})

    def test_each_typescript_form_is_found_with_its_line(self) -> None:
        self.assert_files({"sdk/ts/c.ts": TS_FORMS})

    def test_each_astro_form_is_found_with_its_line(self) -> None:
        self.assert_files({"website/src/components/A.astro": ASTRO_FORMS})

    def test_an_html_comment_is_a_form_only_in_astro(self) -> None:
        self.repo.write("website/src/a.ts", f"const s = 1; {SLASHES} {ASTRO_FORMS[-2][0]}\n")
        self.repo.write("website/src/B.astro", "<!-- a comment that is not a suppression -->\n")
        self.assertEqual(self.rows(), [])

    def test_jscpd_markers_are_found_in_every_language_the_duplication_gate_reads(self) -> None:
        read = languages_read_by("duplication")
        self.assertEqual(languages_read_by("inline-suppressions"), read)
        self.assertIn("shell", read)
        forms = [(text, "jscpd-ignore") for text in JSCPD_FORMS]
        # A `#` line is no Go, TypeScript or JavaScript, and their readers refuse it, so
        # those languages hold it in a comment.
        c_family = {"go", "typescript", "javascript"}
        quoted = [(f"{SLASHES} {t}" if t.startswith(HASH) else t, k) for t, k in forms]
        self.assert_files(
            {
                f"scripts/m{suffix}": quoted if lang in c_family else forms
                for suffix, lang in LANGUAGES.items()
                if lang in read
            }
        )

    def test_javascript_has_the_comment_forms_and_not_the_angle_bracket_cast(self) -> None:
        comment_kinds = {f.kind for f in KINDS["javascript"] if f.reads == "comment"}
        self.plant("scripts/d.mjs", [text for text, kind in TS_FORMS if kind in comment_kinds])
        self.assertEqual({kind for _, kind, _ in self.rows()}, comment_kinds)
        self.assertNotIn("unknown-assertion", {f.kind for f in KINDS["javascript"]})

    def test_a_form_the_tools_do_not_read_is_not_reported(self) -> None:
        ts = [
            f"/* * {TS}ignore */",
            "const p: Promise<" + "unknown> = f();",
            "const r = f<" + "unknown>(x);",
            "let a = b as unknown;",
            f"/*\n more text {TS}ignore */",
            f"{SLASHES} rome-ignore lint/suspicious/noDebugger: reason",
            "/* note biome-ignore lint/suspicious/noDebugger: reason */",
        ]
        python = [
            "def f() -> None:",
            "    return None",
            f"{HASH} {NO_TYPE_CHECK} named in a comment",
            f"names = ['{NO_TYPE_CHECK}']",
            f"run_{NO_TYPE_CHECK}_twice()",
            f"{HASH} {JSCPD.upper()}START",
            f"{HASH} {JSCPD.replace(':', ': ')}end",
        ]
        self.repo.write("sdk/ts/e.ts", "".join(line + "\n" for line in ts))
        self.repo.write("sdk/python/f.py", "".join(line + "\n" for line in python))
        self.repo.write("sdk/go/n.go", f"{SLASHES} lint:ignore U1000 reason\n")
        self.assertEqual(self.rows(), [])

    def test_a_comment_directive_inside_a_literal_is_not_a_suppression(self) -> None:
        literals = {
            "scripts/gen.mjs": [
                f'const header = "{TS_NOCHECK}\\n";',
                f'const h = "a" + "{TS_NOCHECK}";',
                f"const s = \"it's\" + '{TS_NOCHECK}';",
                f'const q = s.split(\'"\').join("{TS_NOCHECK}");',
                f'const t = "/{TS_NOCHECK}";',
                f"const m = `\n{TS_NOCHECK}\n`;",
                f"const r = /{CAST.removeprefix('const x = ').removesuffix(';')}/;",
                f'const k = "{CAST}";',
            ],
            "sdk/python/d.py": [
                f"text = '{NOQA}'",
                f'x = "a" + "{NOQA}"',
                f"x = \"it's\" + '{NOQA}'",
                f'y = """\n{NOQA}\n"""',
                f'z = f"{{x}}{NOQA}"',
            ],
            "sdk/go/s.go": [
                f'var r, t = \'"\', "{NOLINT}"',
                f'var z = "a\\"{NOLINT}"',
                f"var h = `\n{NOLINT}\n`",
            ],
            "website/src/S.astro": [
                f"{FENCE}\nconst g = \"it's\" + '{TS_NOCHECK}';",
                f'const k = "{CAST}";\n{FENCE}',
                f"<script>\nconst h = \"it's\" + '{TS_NOCHECK}';\n</script>",
            ],
        }
        for path, texts in literals.items():
            self.plant(path, texts)
        self.assertEqual(self.rows(), [])

    def test_a_comment_directive_right_after_a_closing_quote_is_a_suppression(self) -> None:
        nocheck_free = f"{SLASHES} {TS}ignore"
        self.assert_files(
            {
                "sdk/go/n.go": [
                    (f'var s = "a"{NOLINT}', "nolint"),
                    (f'var r, t = \'"\', "x"{NOLINT}', "nolint"),
                    (f'var u = "a\\""{NOLINT}', "nolint"),
                    (f'var v = `a"b` + "x"/* {HASH}nosec */', "nosec"),
                ],
                "sdk/python/d.py": [
                    (f'c = "x"{NOQA}', "noqa"),
                    (f"e = ''{TYPE_IGNORE}", "type-ignore"),
                    (f't = "{NOQA}"{NOQA}', "noqa"),
                    (f'h = "{HASH}" {HASH} isort: skip', "isort-skip"),
                    (f"x = \"don't\" + 'a'{NOQA}", "noqa"),
                    (f'y = \'"\' + "a"{NOQA}', "noqa"),
                    (f'z = "a\\"b"{NOQA}', "noqa"),
                    (f'w = """\n{NOQA} in a string\nend"""{NOQA}', "noqa"),
                ],
                "sdk/ts/e.ts": [
                    (f"const a = `b`{nocheck_free}", "ts-ignore"),
                    (f"const s = \"it's\" + 'b'{nocheck_free}", "ts-ignore"),
                    (f'const r = /"/.test(s) || "a"{nocheck_free}', "ts-ignore"),
                    (f'const t = `a${{"`"}}`{nocheck_free}', "ts-ignore"),
                    (f"const q = `x\nend of query`{nocheck_free}", "ts-ignore"),
                    (f'const c = "b"/* {TS}ignore */', "ts-ignore"),
                ],
                "website/src/Q.astro": [
                    (f"{FENCE}\nconst s = \"it's\" + 'b'{nocheck_free}", "ts-ignore"),
                    (
                        f"{FENCE}\n<p>It's 'odd'<!-- biome-ignore lint/a11y/useAltText -->",
                        "biome-ignore",
                    ),
                ],
            }
        )

    def test_a_marker_a_generator_writes_into_a_template_literal_is_not_a_suppression(
        self,
    ) -> None:
        generator = (GATES.parent / "sdk-types" / "gen_strict_validators.mjs").read_text()
        whole = generator.replace('${"' + TS + '"}nocheck', TS + "nocheck")
        self.assertIn(f"\n{TS_NOCHECK}", whole)
        self.repo.write("scripts/sdk-types/gen_strict_validators.mjs", whole)
        self.assertEqual(self.rows(), [])

    def test_generated_files_are_not_read_and_the_site_is(self) -> None:
        generated = f"// Code generated by protoc-gen-go. DO NOT EDIT.\n\nvar x = 1 {NOLINT}\n"
        self.repo.write("gen/go/fora/gen.go", generated)
        hand = f'// Package a.\npackage a\n\nconst h = "Code generated"\n\nvar y = 1 {NOLINT}\n'
        self.repo.write("sdk/go/hand.go", hand)
        self.repo.write("website/e.ts", f"{TS_IGNORE}\n")
        self.repo.write("gen/ts/strict/f.ts", f"// Code generated. DO NOT EDIT.\n{TS_IGNORE}\n")
        self.repo.write("gen/ts/tests/g.ts", f"{TS_IGNORE}\n")
        self.repo.write(
            "schemas/h.go", f"// Package schemas.\npackage schemas\n\nvar z = 1 {NOLINT}\n"
        )
        self.assertEqual(
            self.rows(),
            [
                ("gen/ts/tests/g.ts", "ts-ignore", TS_IGNORE),
                ("schemas/h.go", "nolint", f"var z = 1 {NOLINT}"),
                ("sdk/go/hand.go", "nolint", f"var y = 1 {NOLINT}"),
                ("website/e.ts", "ts-ignore", TS_IGNORE),
            ],
        )

    def test_an_untracked_file_is_not_read(self) -> None:
        self.repo.write("sdk/h.py", f"x = 1  {NOQA}\n", stage=False)
        self.assertEqual(self.rows(), [])

    def test_a_number_in_the_line_is_part_of_its_identity(self) -> None:
        line = f"assert f(x) == (3 > 2)  {NOQA}"
        self.repo.write("sdk/python/g.py", line + "\n")
        self.assertEqual(self.rows(), [("sdk/python/g.py", "noqa", line)])


class ScannerThroughTheRatchetTest(unittest.TestCase):
    """inline_suppressions.py run by ratchet.py, as its gate runs it."""

    def setUp(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        self.repo = RatchetRepo(Path(tmp))
        add_comment_readers(self.repo)

    def gate(self, command: str) -> tuple[int, str]:
        proc = self.repo.gate("inline-suppressions", command)
        return proc.returncode, proc.stdout + proc.stderr

    def test_a_new_suppression_fails_and_a_number_change_in_one_is_a_new_one(self) -> None:
        self.repo.write("sdk/python/g.py", f"x = f(3 > 2)  {NOQA}\n")
        self.assertEqual(self.gate("record")[0], 0)
        self.assertEqual(self.gate("check"), (0, ""))
        self.repo.write("sdk/python/g.py", f"x = f(4 > 2)  {NOQA}\n")
        code, out = self.gate("check")
        self.assertEqual(code, 1, out)
        self.assertIn("findings not in the baseline", out)
        self.assertIn("baseline entries that no longer occur", out)

    def test_an_npm_install_that_does_not_match_the_lock_stops_the_gate(self) -> None:
        lock = self.repo.root / "scripts" / "gates" / "package-lock.json"
        pinned = json.loads(lock.read_text())
        pinned["packages"]["node_modules/typescript"]["version"] = "6.0.2"
        lock.write_text(json.dumps(pinned))
        code, out = self.gate("check")
        self.assertEqual(code, 1, out)
        self.assertIn("scripts/gates", out)
        self.assertIn("do not match their lockfiles", out)

    def test_a_jscpd_marker_in_a_shell_script_is_a_new_suppression(self) -> None:
        self.repo.write("scripts/a.sh", "echo a\n")
        self.assertEqual(self.gate("record")[0], 0)
        self.repo.write("scripts/a.sh", f"echo a  {HASH} {JSCPD}start\n")
        code, out = self.gate("check")
        self.assertEqual(code, 1, out)
        self.assertIn("findings not in the baseline", out)
        self.assertIn("scripts/a.sh: [jscpd-ignore]", out)


class SuppressionCarryTest(unittest.TestCase):
    """The gate with --base-ref: a suppression's entry never moves to another file.

    On main, sdk/ts/src/old.ts opens with a baselined file-wide suppression.
    """

    OLD = "sdk/ts/src/old.ts"

    def setUp(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        self.repo = RatchetRepo(Path(tmp))
        add_comment_readers(self.repo)
        self.repo.write(self.OLD, f"{TS_NOCHECK}\nexport const a = 1;\nexport const b = 2;\n")
        self.assertEqual(self.gate("record").returncode, 0)
        self.repo.branch_off_main("introduce the gate")

    def gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        return self.repo.gate("inline-suppressions", *args)

    def assert_new(self, path: str) -> None:
        """Assert that `record` and `check` with --base-ref refuse the suppression in `path`."""
        proc = self.gate("record", "--base-ref", "main")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("findings not in the baseline (fix them", proc.stdout)
        self.assertIn(f"{path}: [ts-nocheck]", proc.stdout)
        self.repo.write_entries(
            [
                {
                    "path": path,
                    "rule": "ts-nocheck",
                    "message": "inline suppression",
                    "source": TS_NOCHECK,
                    "count": 1,
                }
            ]
        )
        proc = self.gate("check", "--base-ref", "main")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("baseline entries added since main", proc.stdout)

    def test_a_suppression_removed_from_one_file_and_added_to_a_new_one_is_new(self) -> None:
        self.repo.write(self.OLD, "export const a = 1;\nexport const b = 2;\n")
        self.repo.write("sdk/ts/src/brand_new.ts", f"{TS_NOCHECK}\nexport function z(q) {{}}\n")
        self.assert_new("sdk/ts/src/brand_new.ts")

    def test_a_suppression_in_a_file_git_sees_as_a_copy_is_new(self) -> None:
        original = (self.repo.root / self.OLD).read_text()
        self.repo.write("sdk/ts/src/copy.ts", original + "export function z(q) {}\n")
        self.repo.write(self.OLD, "export const a = 1;\nexport const b = 2;\n")
        status = self.repo.git("diff", "--name-status", "-M", "-C", "main")
        self.assertIn("C", [s[0] for s in status.split()], status)
        self.assert_new("sdk/ts/src/copy.ts")

    def test_a_suppression_follows_its_renamed_file(self) -> None:
        self.repo.git("mv", self.OLD, "sdk/ts/src/renamed.ts")
        proc = self.gate("record", "--base-ref", "main")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("sdk/ts/src/renamed.ts: [ts-nocheck]", proc.stderr)
        proc = self.gate("check", "--base-ref", "main")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
