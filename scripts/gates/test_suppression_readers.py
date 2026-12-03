"""Tests for the comment readers behind inline_suppressions.py (lexers.py, gocomments and
ts-comments.mjs), run through the scanner's command line: which sources a reader
refuses, where each comment's row is, and which literals hide a code form.

The markers are assembled from parts, so this file holds no suppression of its own.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import unittest

from suppression_harness import (
    CAST_EXPR,
    FENCE,
    HASH,
    NO_TYPE_CHECK,
    NOLINT,
    SLASHES,
    TS_IGNORE,
    TYPE_IGNORE,
    SuppressionsTestCase,
)

# The reason scope.read gives for a carriage return that does not end a CRLF.
LONE_CR = "a carriage return that no line feed follows"


class ReaderRefusalTest(SuppressionsTestCase):
    """A source its language's reader cannot read stops the gate with the reader's
    message, and one whose line ends the languages read differently stops it before any
    reader runs; each message names the file, and the gate never falls back to a guess."""

    def assert_refused(self, path: str, text: str, reason: str) -> None:
        self.repo.write(path, text)
        message = self.refusal()
        self.assertIn(path, message)
        self.assertIn(reason, message)
        # A source a reader refuses is the author's to fix, not a missing tool.
        self.assertNotIn("Install it with", message)

    def test_python_that_does_not_tokenize_is_refused(self) -> None:
        self.assert_refused("sdk/python/r.py", "x = (\n", "unexpected EOF")

    def test_go_that_does_not_scan_is_refused(self) -> None:
        self.assert_refused("sdk/go/r.go", 'package r\n\nvar s = "open\n', "not terminated")

    def test_typescript_that_does_not_parse_is_refused(self) -> None:
        self.assert_refused("sdk/ts/r.ts", "const s = `open\n", "Unterminated template")

    def test_javascript_is_parsed_as_javascript(self) -> None:
        # An angle-bracket cast is TypeScript only: JavaScript reads `<Z>` as an
        # unclosed JSX element, so the file does not parse.
        self.assert_refused("scripts/r.mjs", "const x = <Z>y;\n", "JSX element")

    def test_an_astro_frontmatter_that_does_not_parse_is_refused(self) -> None:
        text = f"{FENCE}\nconst s = `open\n{FENCE}\n<p>x</p>\n"
        self.assert_refused("website/src/R.astro", text, "Unterminated template")

    def test_an_astro_template_the_compiler_cannot_parse_is_refused(self) -> None:
        text = '<div title="open>\n<p>x</p>\n'
        self.assert_refused("website/src/T.astro", text, "Unterminated quoted attribute")

    def test_a_line_end_the_ratchet_does_not_split_at_is_refused(self) -> None:
        for path, end in (("sdk/python/c.py", "\u2029"), ("sdk/ts/l.ts", "\u2028")):
            with self.subTest(path=path):
                self.assert_refused(path, f"x = 1{end}y = 2\n", "U+2028 or U+2029")
                self.repo.git("rm", "-q", "-f", path)

    def test_a_carriage_return_go_reads_inside_a_comment_is_refused(self) -> None:
        # Go reads the carriage return as white space, so its comment runs on over the
        # backquote. The line is counted at each line feed, the column in characters.
        text = f"package r\r\n\r\n// é\rvar _ = `\r\nvar x = 1 {NOLINT}\r\n// `\r\n"
        self.assert_refused("sdk/go/r.go", text, f"sdk/go/r.go:3:5: {LONE_CR}")

    def test_a_carriage_return_no_line_feed_follows_is_refused_in_every_language(self) -> None:
        for path, text, at in (
            ("sdk/python/c.py", "x = 1\ry = 2\n", "1:6"),
            ("sdk/ts/c.ts", "const a = 1;\r", "1:13"),
        ):
            with self.subTest(path=path):
                self.assert_refused(path, text, f"{path}:{at}: {LONE_CR}")
                self.repo.git("rm", "-q", "-f", path)


class ReaderRowsTest(SuppressionsTestCase):
    """Each comment is reported on the row scope.lines gives it, whatever the reader's
    own idea of lines, and only text the reader calls a comment is one."""

    def test_a_go_comment_after_non_ascii_text_is_read_at_its_characters(self) -> None:
        # The Go scanner counts in bytes; most Go files here hold a non-ASCII character
        # in a comment or a string before a later comment.
        self.assert_files(
            {"sdk/go/u.go": [(f'package u\n\n// é — ü\nvar s = "ß"\nvar x = 1 {NOLINT}', "nolint")]}
        )

    def test_a_go_line_directive_does_not_move_a_comment(self) -> None:
        directive = f"{SLASHES}line other.go:100"
        self.assert_files(
            {"sdk/go/d.go": [(f"package d\n\n{directive}\nvar x = 1 {NOLINT}", "nolint")]}
        )

    def test_a_jsdoc_is_one_comment_and_the_code_after_it_is_read(self) -> None:
        line = f"/** @deprecated {SLASHES} use g */ export const t = {CAST_EXPR};"
        self.assert_files({"sdk/ts/j.ts": [(line, "as-unknown-as")]})

    def test_a_comment_before_a_trailing_jsdoc_is_read(self) -> None:
        self.repo.write("sdk/ts/t.ts", f"const a = 1;\n{TS_IGNORE}\n/** end */\n")
        self.assertEqual(self.named_lines(), [("sdk/ts/t.ts", "ts-ignore", TS_IGNORE)])

    def test_a_file_with_crlf_line_ends_is_read_at_its_lines(self) -> None:
        # The Go comment spans ten lines: a carriage return left in it would end its span
        # nine characters early, before the #nosec.
        comment = "/*\n" + "".join(f" line {n}\n" for n in range(8)) + f" {HASH}nosec G104 */"
        files = {
            "sdk/go/c.go": f"package c\n\n{comment}\nvar x = 1 {NOLINT}\n",
            "sdk/python/c.py": f"y = '''a\nb'''\nz = f(y)  {TYPE_IGNORE}\n",
            "sdk/ts/c.ts": f"const q = `a\nb`;\n{TS_IGNORE}\n",
        }
        for path, text in files.items():
            self.repo.write(path, text.replace("\n", "\r\n").encode())
        self.assertEqual(
            self.named_lines(),
            [
                ("sdk/go/c.go", "nosec", f"{HASH}nosec G104 */"),
                ("sdk/go/c.go", "nolint", f"var x = 1 {NOLINT}"),
                ("sdk/python/c.py", "type-ignore", f"z = f(y)  {TYPE_IGNORE}"),
                ("sdk/ts/c.ts", "ts-ignore", TS_IGNORE),
            ],
        )


class AstroRegionsTest(SuppressionsTestCase):
    """The Astro compiler says which parts of a component are TypeScript; each is parsed
    on its own, and every form counts anywhere in the rest."""

    BIOME = "<!-" + "- biome-ignore lint/a11y/noDistractingElements: x -->"

    def test_a_template_comment_after_any_script_tag_shape_is_counted(self) -> None:
        self.assert_files(
            {
                "website/src/A.astro": [
                    (f'<script src="x.js" />\n<p>It is {self.BIOME}</p>', "biome-ignore"),
                    (f"<script>\nconst a = 1;</script>\n<p>{self.BIOME}</p>", "biome-ignore"),
                    (
                        f'<script type="application/json">\n{{"a": 1}}\n</script>\n'
                        f"<p>{self.BIOME}</p>",
                        "biome-ignore",
                    ),
                ]
            }
        )

    def test_each_region_is_parsed_on_its_own(self) -> None:
        # The frontmatter ends without a semicolon and the script opens with a regular
        # expression: parsed as one text, the `/` would read as division. The non-ASCII
        # text in the frontmatter and the template moves the compiler's byte offsets off
        # the characters of each later region.
        first = f'/x/.test(s) || "a"{TS_IGNORE}'
        second = f'const t = "it\'s"{TS_IGNORE}'
        component = (
            f'{FENCE}\nconst ü = "é" + b\n{FENCE}\n<script>\n{first}\n</script>\n'
            f"<p>é</p>\n<script>\n{second}\n</script>\n"
        )
        self.repo.write("website/src/B.astro", component)
        self.assertEqual(
            self.named_lines(),
            [
                ("website/src/B.astro", "ts-ignore", first),
                ("website/src/B.astro", "ts-ignore", second),
            ],
        )


class LiteralBlankingTest(SuppressionsTestCase):
    """A code form inside any kind of literal is not counted; outside one, it is."""

    def test_a_code_form_in_a_literal_of_each_kind_is_not_counted(self) -> None:
        self.repo.write(
            "sdk/ts/k.ts",
            f'const a = "{CAST_EXPR}";\n'
            f"const b = `{CAST_EXPR}`;\n"
            f"const c = `{CAST_EXPR} ${{x}} {CAST_EXPR} ${{y}} {CAST_EXPR}`;\n"
            f"const d = /{CAST_EXPR}/;\n",
        )
        self.repo.write(
            "sdk/python/k.py",
            f'a = "{NO_TYPE_CHECK}"\nb = f"{{x}} {NO_TYPE_CHECK}"\nc = """\n{NO_TYPE_CHECK}\n"""\n',
        )
        self.repo.write("sdk/go/k.go", f"package k\n\nvar a = `\n{NOLINT}\n`\n")
        self.assertEqual(self.named_lines(), [])

    def test_a_code_form_beside_a_literal_is_counted(self) -> None:
        self.assert_files(
            {
                "sdk/ts/k.ts": [(f"const c = `${{{CAST_EXPR}}}`;", "as-unknown-as")],
                "sdk/python/k.py": [(f'b = f"{{{NO_TYPE_CHECK}}}"', "no-type-check")],
            }
        )


if __name__ == "__main__":
    unittest.main()
