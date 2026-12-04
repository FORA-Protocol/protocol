"""Tests for private_references.py, run through its command line.

Each test copies the gate modules into a throwaway git repository, writes and
stages files, and reads the rows the script prints. Every reference is
assembled from parts, so this file holds none of its own.

Run: python3 -m unittest discover -s scripts/gates -p 'test_*.py'
"""

from __future__ import annotations

import unittest

from scan_formats import field
from scanner_harness import ScannerTestCase

SCANNER = "private_references.py"
KEY = "FOR" + "A-84"
# The project's former name, which scripts/check-doc-conformance.sh refuses verbatim.
FORMER = "RA" + "MP"
# The reference implementation's owner and name, as the scanner's SLUG, and its URL on GitHub.
SLUG = "FORA-" + "Protocol/reference-implementation"
SLUG_URL = f"https://github.com/{SLUG}"
# The decisions' index, a decision file's path up to its number, and the prefix of a cited number.
INDEX = "docs/architecture/README.md"
DECISION = "docs/architecture/adr-"
ADR = "AD" + "R-"


def index_row(number: str, ref: str) -> str:
    """Return an index row that links decision `number` at `ref`."""
    return f"| [{number}]({SLUG_URL}/blob/{ref}/{DECISION}{number}-x.md) | x |"


SDK_ROW = index_row("020", "v1.1.0")

# One line per form, with the kind the scanner reports it as.
FORMS = [
    (f"tracked as {KEY}", "tracker-key"),
    ("filed in Ji" + "ra", "tracker"),
    ("https://example.atlass" + "ian.net/browse/X", "tracker"),
    ("run bd show from the Be" + "ads tracker", "tracker"),
    ("cat .be" + "ads/issues.jsonl", "tracker"),
    ("the unset-kind half (for" + "a-4c7)", "task-id"),
    ("child task for" + "a-4c7.2", "task-id"),
    (f"tracked as {FORMER}-12", "tracker-key"),
    (f"the half ({FORMER.lower()}-4c7)", "task-id"),
    ("see agentic-content-" + "access-un015", "private-repository"),
    ("derived in pi" + "arch", "private-repository"),
    ("the pi-" + "terraform stack", "private-repository"),
    ("open /" + "Users/dev/notes.txt", "local-path"),
    ("`/" + "home/dev/x`", "local-path"),
    ("file://" + "/Us" + "ers/dev/x", "local-path"),
    ("C:\\" + "Users\\dev\\x", "local-path"),
    ("cd ~/" + "projects/protocol", "local-path"),
    ("the worker (src/" + "edge/src/verify.ts)", "service-path"),
    ("the shim in src/" + "mcp/shim.py", "service-path"),
    ("src/" + "exchange/internal/signing", "service-path"),
    ("ported from internal/" + "somepkg/x.go", "service-path"),
    ("ported from ./internal/" + "somepkg", "service-path"),
    ("the edge tests in src/" + "edge/test/app.test.ts", "service-path"),
    ("run ./src/" + "broker/main.go", "service-path"),
]

# Spellings that hide a reference from a plain match, with the kind still reported.
EVASIONS = [
    ("in any case: For" + "a-123", "tracker-key"),
    ("joined to a word: fix_FOR" + "A-123", "tracker-key"),
    ("an HTML reference: FOR" + "A&#45;123", "tracker-key"),
    *[(f"dash U+{c:04X}: FOR" + f"A{chr(c)}123", "tracker-key") for c in range(0x2010, 0x2016)],
    *[
        (f"zero-width U+{c:04X}: FO{chr(c)}" + "RA-123", "tracker-key")
        for c in (0x200B, 0x200C, 0x200D)
    ],
    ("an encoded dash: FOR" + "A&#8209;123", "tracker-key"),
    ("emphasis inside: FO**" + "RA-123", "tracker-key"),
    ("underscore emphasis inside: FO__" + "RA-123", "tracker-key"),
    ("an escaped hyphen: FOR" + "A\\-123", "tracker-key"),
    ("in any case: Agentic-Content-" + "Access", "private-repository"),
    ("snake case: agentic_content_" + "access", "private-repository"),
    ("camel case: agenticContent" + "Access", "private-repository"),
    ("the superuser's home: /" + "root/projects/notes.txt", "local-path"),
    ("a superuser dot-file: /" + "root/.ssh/id_ed25519", "local-path"),
    ("in upper case: FOR" + "A-4C7", "task-id"),
    ("the home variable: $" + "HOME/projects/protocol", "local-path"),
    ("in lower case: /" + "users/dev/x", "local-path"),
    ("a named home: ~" + "dev/notes", "local-path"),
    ("a macOS temporary directory: /private/var/" + "folders/ab/T/x", "local-path"),
    ('p := "/' + 'Users/alice/projects/x"', "local-path"),
    ("p = '/" + "Users/alice/projects/x'", "local-path"),
    ('{"path": "/' + 'home/alice/work"}', "local-path"),
    ('"/' + 'root/projects/x"', "local-path"),
    ("GOPATH=/" + "root/go/src/x", "local-path"),
    ("built in /" + "root/fora/x", "local-path"),
    ("GET /" + "Users/alice/projects/x", "local-path"),
    ("#/" + "Users/alice/x", "local-path"),
    ("cd /" + "Users/alice", "local-path"),
    ("/" + "home/alice is the dir", "local-path"),
]

# Lines that look close to a reference and are not one.
CLEAN = [
    "https://github.com/org/repo/blob/main/src/" + "edge/src/verify.ts",
    "https://example.com/" + "home/dev",
    "the FORA-" + "Protocol organization and RFC-7638",
    "the file adr-" + "013-agent-key.md, in lower case",
    "sdk/go/internal/" + "vectorio holds the reader",
    "internal/" + "vectorio is this SDK's package",
    "cd src/" + "edge, then run the build",
    "my-src/" + "edge/x and x-internal/" + "somepkg",
    "the for" + "a-c2pa-v1 profile and the for" + "a-exchange image",
    "the my-for" + "a-v2 image",
    "state in ~/" + ".fora/budget.json",
    "key.replace(/~/" + 'g, "~0")',
    "tool state in $" + "HOME/.fora/budget.json",
    "a snake_case name, a FORA_" + "VERSION and a fora_" + "sdk module",
    "GET /" + "users/me/settings returns the caller's settings",
    "POST /" + "users/me/keys, PUT /" + "users/me/keys/1 and PATCH /" + "users/me/keys/2",
    "DELETE /" + "users/me/keys/3 removes a key",
    "mysrc/" + "edge/x, v2.src/" + "edge/x, xinternal/" + "somepkg and v2.internal/" + "somepkg",
    "the endpoint /" + "users/me returns the caller",
    '"pointer": "/' + 'root/child/name" and #/' + "root/child/name",
    "x & ~" + "mask/2 and y ~" + "mask/2",
    f"another repository: https://github.com/{SLUG}-examples/blob/main/x",
    f"another owner: https://github.com/x{SLUG}/blob/main/x",
    f"another name: https://github.com/{SLUG}_x/blob/main/x",
    f"x{ADR}777 and {ADR}7770",
    f"1{ADR}777 and -{ADR}777",
    f"another owner: https://github.com/1{SLUG}/blob/main/x and https://github.com/-{SLUG}/blob/main/x",
]


class PrivateReferencesTest(ScannerTestCase):
    scanner = SCANNER
    message = "private reference"

    def prepare(self) -> None:
        """Copy the scanner, and hold one package under sdk/go/internal."""
        super().prepare()
        self.repo.write("sdk/go/internal/vectorio/vectorio.go", "package vectorio\n")

    def test_each_form_is_found_with_its_kind_and_line(self) -> None:
        self.repo.write("docs/notes.md", "".join(f"  {text}\n" for text, _ in FORMS))
        self.assertEqual(
            self.named_lines(), [("docs/notes.md", kind, text) for text, kind in FORMS]
        )

    def test_a_hidden_spelling_is_still_found(self) -> None:
        self.repo.write("docs/hidden.md", "".join(f"{text}\n" for text, _ in EVASIONS))
        self.assertEqual(
            self.named_lines(), [("docs/hidden.md", kind, text) for text, kind in EVASIONS]
        )

    def test_a_key_split_across_a_line_break_is_found_on_its_first_line(self) -> None:
        self.repo.write("docs/split.md", "intro\nsee FOR" + "A-\n84 for the details\n")
        self.assertEqual(
            self.scanned(),
            [("docs/split.md", "2", "tracker-key", field(None), "private reference")],
        )

    def test_a_kind_is_reported_once_per_line(self) -> None:
        self.repo.write("docs/twice.md", f"see {KEY} and FOR" + "A-\n85 too\n")
        self.assertEqual(
            self.scanned(),
            [("docs/twice.md", "1", "tracker-key", field(None), "private reference")],
        )

    def test_a_key_split_across_two_comment_lines_is_found(self) -> None:
        pairs = [
            "// see FOR" + "A-\n// 84 for details",
            "# see FOR" + "A-\n# 84",
            " * see FOR" + "A-\n * 84",
            "-- see FOR" + "A-\n-- 84",
        ]
        self.repo.write("docs/comments.txt", "\n".join(pairs) + "\n")
        rows = [(line, kind) for _, line, kind, _, _ in self.scanned()]
        self.assertEqual(
            rows,
            [
                ("1", "tracker-key"),
                ("3", "tracker-key"),
                ("5", "tracker-key"),
                ("7", "tracker-key"),
            ],
        )

    def test_a_task_id_and_a_repository_name_split_across_a_line_break_are_found(self) -> None:
        self.repo.write(
            "docs/split.md",
            "see for" + "a-\n4c7 for the task\nsee agentic-content-\n" + "access for the code\n",
        )
        self.assertEqual(
            [(line, kind) for _, line, kind, _, _ in self.scanned()],
            [("1", "task-id"), ("3", "private-repository")],
        )

    def test_a_word_and_a_minus_on_the_next_line_are_not_joined(self) -> None:
        self.repo.write(
            "docs/prose.md", "the protocol is called FOR" + "A\n-1 point on the scale\n"
        )
        self.assertEqual(self.scanned(), [])

    def test_a_tracked_path_is_read_too(self) -> None:
        for key in (KEY, f"{FORMER}-12"):
            self.repo.write(f"docs/{key}-notes.md", "clean\n")
        self.assertEqual(
            self.scanned(),
            [
                (
                    f"docs/{key}-notes.md",
                    field(None),
                    "tracker-key",
                    field(None),
                    "private reference in the path",
                )
                for key in sorted((KEY, f"{FORMER}-12"))
            ],
        )

    def test_utf16_text_with_a_byte_order_mark_is_read(self) -> None:
        for order in ("le", "be"):
            text = f"\ufeffsee {KEY}\n".encode(f"utf-16-{order}")
            self.repo.write(f"docs/wide-{order}.txt", text)
        self.assertEqual(
            self.scanned(),
            [
                (f"docs/wide-{order}.txt", "1", "tracker-key", field(None), "private reference")
                for order in ("be", "le")
            ],
        )

    def test_a_decision_a_reader_cannot_open_is_found(self) -> None:
        self.repo.write(f"{DECISION}001-gates.md", "# the gates\n")
        self.repo.write(f"{DECISION}002-x.MD", "# another case\n")
        self.repo.write(f"{DECISION}003-a_b.c-1.md", "# a name with _ . - and a digit\n")
        self.repo.write("docs/architecture/old/adr-004-x.md", "# below docs/architecture\n")
        self.repo.write("docs/other.md", f"{index_row('031', 'v1.1.0')}\n")
        unpinned = index_row("013", "main")
        candidate = index_row("777", "v1.1.0-rc1")
        self.repo.write(INDEX, f"{SDK_ROW}\n{unpinned}\n{candidate}\n")
        cited = [
            f"{ADR}001 here",
            f"{ADR}002",
            f"{ADR}003",
            f"{ADR}004",
            f"{ADR}031",
            f"reference-implementation {ADR}020 §8",
            f"{ADR}013",
            f"{ADR}777",
            ADR[:-1] + "\u2011778",
        ]
        self.repo.write("docs/notes.md", "".join(f"{line}\n" for line in cited))
        self.assertEqual(
            self.named_lines(),
            [
                (INDEX, "unpinned-link", unpinned),
                (INDEX, "unpinned-link", candidate),
                ("docs/notes.md", "adr", f"{ADR}002"),
                ("docs/notes.md", "adr", f"{ADR}004"),
                ("docs/notes.md", "adr", f"{ADR}031"),
                ("docs/notes.md", "adr", f"{ADR}013"),
                ("docs/notes.md", "adr", f"{ADR}777"),
                ("docs/notes.md", "adr", ADR[:-1] + "\u2011778"),
            ],
        )

    def test_only_a_github_file_link_at_a_release_makes_a_decision_citable(self) -> None:
        path = f"{DECISION}0"
        rows = [
            ("20", f"See {SLUG_URL}/blob/v1.1.0/{path}20-sdk.md."),
            ("21", f"{SLUG_URL}/blob/v1.1.0/{path}21-sdk.md: the SDK"),
            ("31", f'"{SLUG}@v1.1.0/{path}31-x.md"'),
            ("32", f"{SLUG_URL}/{path}32-x.md?ref=v1.1.0"),
            ("33", f"https://gitlab.com/{SLUG}/blob/v1.1.0/{path}33-x.md"),
            ("34", f"{SLUG_URL}/tree/v1.1.0/{path}34-x.md"),
            ("35", f"https://github.com/{SLUG}@v1.1.0/{path}35-x.md"),
            ("36", f"https://github.com/x{SLUG}/blob/v1.1.0/{path}36-x.md"),
            ("37", f"{SLUG_URL}/blob/v1.1.0/vendor/{path}37-x.md"),
            ("38", f"{SLUG_URL}-fork/blob/v1.1.0/{path}38-x.md"),
            ("39", f"https://github.com/x/{SLUG}/blob/v1.1.0/{path}39-x.md"),
            ("40", f"{SLUG_URL}/blob/v1.1.0/DOCS/architecture/adr-040-x.md"),
            ("41", f"{SLUG_URL}/BLOB/v1.1.0/{path}41-x.md"),
        ]
        self.repo.write(INDEX, "".join(f"{r}\n" for _, r in rows))
        self.repo.write("docs/notes.md", "".join(f"{ADR}0{n}\n" for n, _ in rows))
        self.assertEqual(
            self.named_lines(), [("docs/notes.md", "adr", f"{ADR}0{n}") for n, _ in rows[2:]]
        )

    def test_each_url_into_the_reference_implementation_must_name_a_release(self) -> None:
        unpinned = [
            f"see {SLUG_URL}/blob/main/src/exchange/RUNBOOK.md",
            f'source = "git::{SLUG_URL}.git//deploy/edge?ref=main"',
            f"git clone --branch main {SLUG_URL}",
            f"git clone {SLUG_URL}",
            f"see {SLUG_URL}/tree/V1.1.0",
            f"see {SLUG_URL}/tree/v1.1.0-rc1",
            f"see {SLUG_URL}/tree/v1.1.0.1",
            f"see {SLUG_URL}/tree/v1.1.0x",
            f"see {SLUG_URL}/tree/v1-1-0",
            f"see https://raw.githubusercontent.com/{SLUG}/main/README.md",
            f"see {SLUG_URL}/x/blob/v1.1.0/a.md",
            f"git clone --branch v1.1.0 --depth 1 {SLUG_URL}",
            f"see {SLUG_URL}/raw/main/README.md",
            f'coordinate: "{SLUG}@main",',
            f'source = "github.com/{SLUG}//deploy/edge?ref=main"',
            f"see {SLUG_URL}/blob/v1.1.0/a.md,{SLUG_URL}/blob/main/b.md",
            f"see {SLUG_URL}/blob/v1.1.0/a.md;{SLUG_URL}/blob/main/b.md",
            f"| {SLUG_URL}/blob/v1.1.0/a.md|{SLUG_URL}/blob/main/b.md |",
            f"see GitHub.com/{SLUG}/blob/main/x",
            "see https://github.com/fora-" + "protocol/Reference-Implementation/blob/main/x",
            f"[v1.1.0]({SLUG_URL}/blob/main/x.md)",
            f"[a]({SLUG_URL}/tree/v1.1.0),[b]({SLUG_URL}/blob/main/x)",
            f"SDK v1.1.0 is at {SLUG_URL}/blob/main/x",
            f"see {SLUG_URL}/tree/main#v1.1.0",
            f"see {SLUG_URL}/blob/v1.1.0/../main/x.go",
            f"see {SLUG_URL}/blob/v1.1.0/%2e%2e/main/x.go",
            f"github:{SLUG}#main",
            f"github:{SLUG}#v1.1.0",
            f"pip install git+{SLUG_URL}.git@main",
            f"see {SLUG_URL}.x@v1.1.0",
        ]
        pinned = [
            f"see [the runbook]({SLUG_URL}/blob/v1.1.0/RUNBOOK.md#3-troubleshooting)",
            f"see {SLUG_URL}/tree/v1.1.0#readme, and it is at {SLUG_URL}/tree/v1.1.0.",
            f'source = "git::{SLUG_URL}.git//deploy/edge?ref=v1.1.0"',
            f'source = "github.com/{SLUG}//deploy/edge?ref=v1.1.0"',
            f"see {SLUG_URL}/raw/v1.1.0/README.md",
            f"see {SLUG_URL}/Tree/v1.1.0/src and {SLUG_URL}/tree/v1.1.0: the source",
            f"<{SLUG_URL}/tree/v1.1.0>",
            f"[{SLUG_URL}/tree/v1.1.0] '{SLUG_URL}/tree/v1.1.0' `{SLUG_URL}/tree/v1.1.0`",
            f"git clone --branch v1.1.0 {SLUG_URL} and git clone -b v1.1.0 {SLUG_URL}",
            f'coordinate: "{SLUG}@v1.1.0",',
            f"pip install git+{SLUG_URL}.git@v1.1.0",
            f"the [`{SLUG}`]({SLUG_URL}/tree/v1.1.0) repository, and {SLUG} in prose",
        ]
        self.repo.write("docs/links.md", "".join(f"{line}\n" for line in unpinned + pinned))
        self.assertEqual(
            self.named_lines(), [("docs/links.md", "unpinned-link", line) for line in unpinned]
        )

    def test_every_url_cites_the_release_the_index_links(self) -> None:
        source = f"the source is at {SLUG_URL}/tree/v1.2.0"
        self.repo.write(INDEX, f"{SDK_ROW}\n{source}\n")
        other = f"see {SLUG_URL}/tree/v1.1.0/a,{SLUG_URL}/tree/v1.2.0/src"
        self.repo.write("docs/links.md", f"see {SLUG_URL}/tree/v1.1.0/src\n{other}\n")
        self.assertEqual(
            self.named_lines(),
            [(INDEX, "other-release", source), ("docs/links.md", "other-release", other)],
        )

    def test_an_index_that_links_two_releases_is_a_finding(self) -> None:
        index = "".join(
            f"{index_row(n, tag)}\n" for n, tag in (("013", "v1.1.0"), ("020", "v1.2.0"))
        )
        self.repo.write(INDEX, index)
        self.repo.write("docs/links.md", f"see {SLUG_URL}/tree/v1.3.0\n")
        rows = self.scanned()
        self.assertIn(
            (
                INDEX,
                field(None),
                "other-release",
                field(None),
                "the index links more than one release",
            ),
            rows,
        )
        self.assertEqual([r for r in rows if r[0] == "docs/links.md"], [])

    def test_a_line_close_to_a_reference_is_not_one(self) -> None:
        self.repo.write("docs/clean.md", "".join(line + "\n" for line in CLEAN))
        self.assertEqual(self.named_lines(), [])

    def test_every_tracked_text_file_is_read_whatever_its_scope(self) -> None:
        line = f"see {KEY}"
        paths = [
            "website/src/a.test.mjs",
            "gen/go/fora/v1/x.go",
            "sdk/parity/symbol-map.json",
            "README",
        ]
        for path in paths:
            self.repo.write(path, f"// Code generated. DO NOT EDIT.\n{line}\n")
        self.assertEqual(self.named_lines(), [(p, "tracker-key", line) for p in sorted(paths)])

    def test_a_row_names_its_line_counted_at_each_newline(self) -> None:
        # A form feed and a lone carriage return end no line for the ratchet.
        self.repo.write("docs/a.md", f"one\x0ctwo\rthree\nsee {KEY}\n")
        self.assertEqual(
            self.scanned(), [("docs/a.md", "2", "tracker-key", field(None), "private reference")]
        )

    def test_a_tracked_link_is_read_as_its_target(self) -> None:
        self.repo.symlink("docs/notes.md", "/" + "Users/dev/notes.md")
        self.assertEqual(
            self.scanned(),
            [
                (
                    "docs/notes.md",
                    field(None),
                    "local-path",
                    field(None),
                    "private reference in the link target",
                )
            ],
        )

    def test_untracked_and_binary_files_are_not_read(self) -> None:
        self.repo.write("docs/draft.md", f"{KEY}\n", stage=False)
        self.repo.write("logo.png", b"\x89PNG\0" + KEY.encode())
        self.assertEqual(self.named_lines(), [])


class ScannerThroughTheRatchetTest(ScannerTestCase):
    """private_references.py run by ratchet.py, as its gate runs it."""

    scanner = SCANNER

    def test_the_empty_baseline_passes_and_a_new_reference_fails(self) -> None:
        self.repo.write("docs/a.md", "clean\n")
        self.assertEqual(self.gate("record")[0], 0)
        self.assertEqual(self.repo.entries(), [])
        self.assertEqual(self.gate("check"), (0, ""))
        self.repo.write("docs/a.md", f"tracked as {KEY}\n")
        code, out = self.gate("check")
        self.assertEqual(code, 1, out)
        self.assertIn("findings not in the baseline", out)
        self.assertIn(KEY, out)

    def test_a_link_to_a_home_directory_fails_the_gate_with_its_row(self) -> None:
        self.repo.write("docs/a.md", "clean\n")
        self.assertEqual(self.gate("record")[0], 0)
        self.repo.symlink("docs/notes.md", "/" + "Users/dev/notes.md")
        code, out = self.gate("check")
        self.assertEqual(code, 1, out)
        self.assertIn("docs/notes.md: [local-path] private reference in the link target", out)


if __name__ == "__main__":
    unittest.main()
