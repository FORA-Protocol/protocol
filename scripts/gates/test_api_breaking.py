"""Tests of the breaks the API gates accept because an SDK's changelog lists them.

Each test releases a tree, breaks two symbols of an SDK, and writes its changelog: the
gate drops the break the changelog names under `### Breaking` of an unreleased section,
and still fails on the other one.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import unittest

from api_harness import GoTestCase, PythonTestCase, TsTestCase

GO_CORE = "package core\n\n// Kept stays.\nfunc Kept() int { return 1 }\n"
GO_BROKEN = (
    "\n// Listed goes.\nfunc Listed() int { return 2 }\n"
    "\n// Unlisted goes.\nfunc Unlisted() int { return 3 }\n"
)
GO_FINDING = "sdk/go/core: [incompatible] sdk/go/core:"
PY_CORE = "def kept() -> int:\n    return 1\n"
PY_BROKEN = "\n\ndef listed() -> int:\n    return 2\n\n\ndef unlisted() -> int:\n    return 3\n"
PY_FINDING = "sdk/python/fora_sdk/core.py: [incompatible]"
TS_CORE = "/** Stays. */\nexport const kept = 1;\n"
TS_BROKEN = "/** Goes. */\nexport const Listed = 2;\n/** Goes. */\nexport const Unlisted = 3;\n"


def changelog(section: str, heading: str, *names: str) -> str:
    """Return an SDK changelog whose section `section` names `names` under `heading`."""
    entries = "".join(f"- `{name}` is removed.\n" for name in names)
    return f"# Changelog\n\n## {section}\n\n### {heading}\n\n{entries}"


class GoBreakingTest(GoTestCase):
    def release(self) -> None:
        self.repo.write("sdk/go/core/core.go", GO_CORE + GO_BROKEN)
        self.tag()
        self.repo.write("sdk/go/core/core.go", GO_CORE)

    def listing(self, section: str, heading: str, *names: str) -> None:
        self.repo.write("sdk/go/CHANGELOG.md", changelog(section, heading, *names))

    def test_a_listed_break_passes_and_an_unlisted_one_still_fails(self) -> None:
        self.release()
        self.listing("Unreleased", "Breaking", "sdk/go/core.Listed")
        self.go_gate()
        self.assert_reported(f"{GO_FINDING} Unlisted: removed")
        self.assertIn("sdk/go/CHANGELOG.md lists the break of sdk/go/core.Listed", self.proc.stderr)
        self.assertIn("name `sdk/go/core.Unlisted` under `### Breaking`", self.proc.stderr)
        self.listing("Unreleased", "Breaking", "sdk/go/core.Listed", "sdk/go/core.Unlisted")
        self.assert_passes(self.go_gate())

    def test_only_the_exact_qualified_name_lists_a_break(self) -> None:
        self.release()
        self.listing("Unreleased", "Breaking", "Listed", "sdk/go/other.Listed", "sdk/go/core")
        self.go_gate()
        self.assert_reported(f"{GO_FINDING} Listed: removed", f"{GO_FINDING} Unlisted: removed")

    def test_another_heading_or_a_released_section_lists_nothing(self) -> None:
        self.release()
        names = ("sdk/go/core.Listed", "sdk/go/core.Unlisted")
        # The manifest is at the last release's version, so that section is released.
        for section, heading in (("Unreleased", "Added"), ("v1.2.1", "Breaking")):
            with self.subTest(section=section, heading=heading):
                self.listing(section, heading, *names)
                self.go_gate()
                self.assert_reported(
                    f"{GO_FINDING} Listed: removed", f"{GO_FINDING} Unlisted: removed"
                )

    def test_the_section_of_the_version_being_released_lists_breaks(self) -> None:
        self.release()
        self.listing("v1.3.0", "Breaking", "sdk/go/core.Listed", "sdk/go/core.Unlisted")
        self.manifests("1.3.0")
        self.tag("v1.3.0")
        self.assert_passes(self.go_gate(commit=False))

    def test_a_listed_removed_package_passes(self) -> None:
        self.repo.write("sdk/go/core/core.go", GO_CORE)
        self.repo.write("sdk/go/gone/gone.go", "package gone\n\n// G goes.\nconst G = 1\n")
        self.tag()
        self.repo.git("rm", "-q", "sdk/go/gone/gone.go")
        self.listing("Unreleased", "Breaking", "sdk/go/gone")
        self.assert_passes(self.go_gate())


class PythonBreakingTest(PythonTestCase):
    def test_a_listed_break_passes_and_an_unlisted_one_still_fails(self) -> None:
        self.repo.write("sdk/python/fora_sdk/core.py", PY_CORE + PY_BROKEN)
        self.tag()
        self.repo.write("sdk/python/fora_sdk/core.py", PY_CORE)
        names = ["fora_sdk.core.listed"]
        self.repo.write("sdk/python/CHANGELOG.md", changelog("Unreleased", "Breaking", *names))
        self.python_gate()
        self.assert_reported(f"{PY_FINDING} unlisted: Public object was removed")
        names.append("fora_sdk.core.unlisted")
        self.repo.write("sdk/python/CHANGELOG.md", changelog("Unreleased", "Breaking", *names))
        self.assert_passes(self.python_gate())

    def test_a_parameter_s_break_is_listed_by_its_function(self) -> None:
        self.repo.write("sdk/python/fora_sdk/__init__.py", "def f() -> int:\n    return 1\n")
        self.tag()
        self.repo.write("sdk/python/fora_sdk/__init__.py", "def f(a: int) -> int:\n    return a\n")
        self.repo.write(
            "sdk/python/CHANGELOG.md", changelog("Unreleased", "Breaking", "fora_sdk.f")
        )
        self.assert_passes(self.python_gate())


class TsBreakingTest(TsTestCase):
    def test_a_listed_break_passes_and_an_unlisted_one_still_fails(self) -> None:
        self.repo.write("sdk/ts/src/hashurl.ts", TS_CORE + TS_BROKEN)
        self.commit_reports()
        self.tag()
        self.repo.write("sdk/ts/src/hashurl.ts", TS_CORE)
        self.update()
        names = ["./hashurl.Listed"]
        self.repo.write("sdk/ts/CHANGELOG.md", changelog("Unreleased", "Breaking", *names))
        self.ts_gate("--base-ref", "HEAD")
        removed = "`export const Unlisted = 3;` is no longer declared"
        self.assert_reported(f"sdk/ts/api/hashurl.api.md: [removed] {removed}")
        names.append("./hashurl.Unlisted")
        self.repo.write("sdk/ts/CHANGELOG.md", changelog("Unreleased", "Breaking", *names))
        self.assert_passes(self.ts_gate("--base-ref", "HEAD"))


if __name__ == "__main__":
    unittest.main()
