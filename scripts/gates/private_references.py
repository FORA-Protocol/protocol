#!/usr/bin/env python3
"""List every reference to a private resource in the tracked files, for its gate.

This repository is public, so no tracked file may point at something a reader
cannot open. The scanner reads every text file git tracks, the documentation
site and the generated code included, and prints one
`path<TAB>line<TAB>kind<TAB>-<TAB>private reference` row per line that
matches a kind, in ratchet.py's `lines` format, so the ratchet keys each
finding by the text of its line. It reads every tracked path too, and prints a
row about the whole file, with `private reference in the path`, for a path that
matches a kind. A tracked symbolic link is read as its target, which is what
git stores, and its rows are about the whole file, with `private reference in
the link target`, because the ratchet reads a named line through the link.

A spelling that hides a reference from a plain match is still found. Each line
is matched as it is and in a normalized form: HTML character references
decoded, the dashes U+2010 to U+2015 read as `-`, the zero-width characters
U+200B to U+200D dropped, and then asterisks, underscores and backslashes
dropped as well. A line that ends inside a key, a task id or a repository name
is also matched joined to the next line, and the finding is reported on the
first. A file that starts with a
UTF-16 byte order mark is read as UTF-16; any other file with a NUL byte in its
first 8000 bytes is binary and is not read.

The kinds. Those in KINDS are patterns; unpinned-link parses each URL; adr,
other-release and the `internal/` half of service-path depend on what the tree
holds:

- tracker-key: an issue key of the project's private tracker (`FORA-` and a
  number, in any letter case, after anything but a letter or a digit), under
  the project's name or its former one. scripts/check-doc-conformance.sh also
  refuses the former name in file contents; this gate reads paths and the
  hidden spellings too.
- tracker: the private tracker by name, or the local task tracker the private
  repositories use.
- task-id: an id of the local task tracker in this project's own form: the
  project's lowercase name, a hyphen, and a short id that holds a digit,
  optionally with dotted child numbers, under the project's name or its former
  one. NOT_TASK_IDS lists the names of that form that are not ids, such as the
  C2PA profile's.
- private-repository: the name of a private repository, in any letter case,
  with its words joined by a hyphen, an underscore or nothing (so in camel case
  too). Some local task ids carry their repository's name as their prefix, and
  this kind finds those.
- local-path: a developer's home directory: `/Users/<name>` or `/home/<name>`
  anywhere, quoted or not; a lower-case `/users/<name>/...` path that does not
  follow an HTTP method, a quote or a `#`; under `/root/`, a dot-file or a
  usual working directory anywhere and any two segments outside that context;
  `C:\\Users\\` in any letter case; a home named by a tilde and a user name; a
  macOS per-user temporary directory (the folders under /private/var); and a
  path under `~/` or `$HOME/` that does not start with a dot. A dot-directory
  there is where a tool keeps its own files, which documentation names on
  purpose. A `file://` URL is read too; a home directory in a web address
  follows its host, so it is not.
- service-path: a path into the services' repository written as though it
  were in this one: one of its source trees (`src/` followed by one of its
  services, the edge worker's whole tree included), or an `internal/` package
  that sdk/go/internal does not hold, either one with or without a leading
  `./`. A link to a published repository names its host first, so a path that
  follows a `/`, a word character, a dot or a hyphen is not a finding.
- adr: a decision cited as `ADR-` and three digits that a reader cannot open:
  docs/architecture holds no file for its number, and the index of the
  reference implementation's decisions in docs/architecture/README.md does not
  link its file on github.com at a release tag (a `blob/` link; a coordinate,
  a `ref=` query or another host does not count).
- unpinned-link: a URL that names the reference implementation's repository
  and whose ref is not a release tag (`v` and three numbers, in that letter
  case). The URL is parsed: its ref is the path segment after `blob/`, `tree/`
  or `raw/`, a `ref=` query value, or the part after `@`; a clone command's
  `--branch` or `-b` argument just before the URL counts too, and the path is
  read with its `.` and `..` segments resolved. A URL with no ref at all is
  unpinned. Link text and the words around a URL do not count, so a
  release written beside a branch link does not pin it. What an unpinned URL
  points at moves with every merge there. The repository's name in prose,
  outside a URL, is a name and is not read.
- other-release: a URL whose release is not the one the index of the reference
  implementation's decisions links: that index declares the release this
  repository cites, and every URL cites the same one, so a bump that misses a
  copy fails. An index that links more than one release is a finding on it.

A pattern that would match its own text spells one character as a class, as in
`[s]`, so this file reads clean. The tests build every sample from parts.

There is no exception list and no inline form. The gate's baseline holds no
entry, and CI refuses a baseline that gains one, so a line this scanner reports
is rewritten, never excused.

Usage: private_references.py   (prints the rows; exits 0)
"""

from __future__ import annotations

import html
import posixpath
import re
import sys
from typing import NamedTuple
from urllib.parse import parse_qs, unquote, urlsplit

from formats import row
from scope import REPO_ROOT, lines, tracked

# Not preceded by a path, a host or a hyphen, so `github.com/org/repo/blob/main/src/...`,
# `sdk/go/internal/...` and `my-src/...` are not read as bare paths. A leading
# `./` still is.
BARE = r"(?<![\w./-])(?:\./)?"
SERVICES = "mcp|edge|exchange|broker|identity|console|onboarding"
# Names of the task-id form that are not task ids: the C2PA profile is named for it.
NOT_TASK_IDS = ("c2pa",)
# Not preceded by a letter or a digit: an underscore or a hyphen before a key
# does not hide it, as a word boundary would let `fix_` do.
START = r"(?<![A-Za-z0-9])"
END = r"(?![A-Za-z0-9])"
# The words the patterns are built from. Each kind in KINDS names the words every
# match of it contains, and TRIGGER is built from those, so a word added here and
# to a pattern is searched for without a second list to keep in step.
# The project's name and its former one, the prefixes of its tracker keys and task ids.
PROJECTS = ("for[a]", "r[a]mp")
PROJECT = "(?:" + "|".join(PROJECTS) + ")"
TRACKER_NAME, TRACKER_HOST, TASK_TRACKER = "jir[a]", "atlassia[n]", "bead[s]"
# The private repositories, each as its words.
REPOSITORY_NAMES = (("agentic", "content", "acces[s]"), ("piarc[h]",), ("pi", "terrafor[m]"))
# Words every home-directory match holds: `/Users/`, `/home/`, `$HOME/`, `/root/`,
# `C:\Users\`, `/private/var/` and `~`.
HOME_WORDS = ("users", "home", "root", "/private/", "~")
TASK_ID = (
    START
    + rf"(?<!-){PROJECT}-(?!(?:"
    + "|".join(NOT_TASK_IDS)
    + r")\b)(?=[a-z0-9]*[0-9])(?=[a-z0-9]*[a-z])[a-z0-9]{2,8}(?:\.[0-9]+)*"
    + END
)
# The words of a repository name, joined by a hyphen, an underscore or nothing.
SEP = r"[-_]?"
REPOSITORIES = "|".join(START + SEP.join(words) + END for words in REPOSITORY_NAMES)
# A home directory. `/Users/<name>` (macOS) and `/home/<name>` (Linux) count in any
# position, quoted or not, with or without a path under the name, matched in their
# own letter case. A leaked path is most often quoted, so that is the safe side to
# err on; a web route under /home is a finding too, so such a line is written
# another way. Lower-case `/users/` is also a common URL path, so it counts
# only as a path, a user name and a file or directory under it, and not after an
# HTTP method, a quote or a `#` (`GET /users/me/settings`, a JSON pointer). Under
# the superuser's home a dot-file or a usual working directory counts anywhere, and
# any two segments count outside that context (root's default GOPATH, go/src under
# /root, among them), so `"/root/child/name"` does not.
NOT_A_PATH_START = r"(?<![\w.#\"'-])(?<!GET )(?<!PUT )(?<!POST )(?<!PATCH )(?<!DELETE )"
ROOT_DIRS = "projects|work|src|code|repos|git|dev|desktop|documents|downloads|tmp"
HOME = (
    r"(?<![\w.-])(?-i:/(?:Users|home)/)[a-z0-9_]"
    + r"|"
    + NOT_A_PATH_START
    + r"(?-i:/users/)[a-z0-9_][\w.-]*/[\w.-]"
    + r"|(?<![\w.-])/root/(?:\.[\w-]|(?:"
    + ROOT_DIRS
    + r")/)"
    + r"|"
    + NOT_A_PATH_START
    + r"/root/[\w-]+/[\w.-]"
    + r"|\b[a-z]:\\+users\\+[a-z0-9_]"
    + r"|(?<![\w.-])/private/var/folder[s]/"
)
HOME_RELATIVE = (
    r"(?<![\w./-])(?:~|\$\{?home\}?)/[a-z0-9_]"
    r"|(?<![\w./&|^-])~[a-z][a-z0-9_-]*/(?=[\w.-]*[a-z])[\w.-]"
)
TRACKER = rf"\b{TRACKER_NAME}\b|{TRACKER_HOST}\.net|\b{TASK_TRACKER}\b|\.{TASK_TRACKER}/"


def longest_word(words: tuple[str, ...]) -> str:
    """Return the longest of a name's words, its character classes not counted."""
    return max(words, key=lambda w: len(w.replace("[", "").replace("]", "")))


RELEASE = r"v[0-9]+\.[0-9]+\.[0-9]+"
REFERENCE_IMPLEMENTATION = "reference-implementation"
# The repository's owner and name, in any letter case, as whole path segments: a
# longer owner (`xFORA-Protocol`) or a longer name (`reference-implementation-x`)
# is another repository, and so is a name with another suffix (`.x`). The name may
# end in `.git`, and an `@ref` may follow it.
SLUG = "FORA-Protocol/" + REFERENCE_IMPLEMENTATION
MENTION = re.compile(r"(?<![\w-])" + SLUG + r"(?:\.git)?(?![\w-]|\.[\w-])", re.IGNORECASE)
# A URL-like run: no space and none of the characters that bracket or quote a link.
URL_RUN = re.compile(r"[^\s()\[\]<>\"'`,;|]+")
REF_SEGMENTS = ("blob", "tree", "raw")
# A clone command's options whose argument is the ref, written just before the URL.
BRANCH_OPTIONS = ("--branch", "-b")


# Each kind: its name, its pattern, and the words one of which every match holds.
KINDS: tuple[tuple[str, re.Pattern[str], tuple[str, ...]], ...] = (
    ("tracker-key", re.compile(START + PROJECT + r"-[0-9]+" + END, re.IGNORECASE), PROJECTS),
    ("tracker", re.compile(TRACKER, re.IGNORECASE), (TRACKER_NAME, TRACKER_HOST, TASK_TRACKER)),
    ("task-id", re.compile(TASK_ID, re.IGNORECASE), PROJECTS),
    (
        "private-repository",
        re.compile(REPOSITORIES, re.IGNORECASE),
        tuple(longest_word(words) for words in REPOSITORY_NAMES),
    ),
    ("local-path", re.compile(f"{HOME}|{HOME_RELATIVE}", re.IGNORECASE), HOME_WORDS),
    ("service-path", re.compile(BARE + rf"src/(?:{SERVICES})/"), ("src/",)),
)
# The kinds a line break can split: a key, a task id, a repository name.
JOINABLE = frozenset({"tracker-key", "task-id", "private-repository"})
DASHES = str.maketrans(
    {chr(c): "-" for c in range(0x2010, 0x2016)} | {0x200B: None, 0x200C: None, 0x200D: None}
)
HIDING = str.maketrans({"*": None, "_": None, "\\": None})
UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")
INTERNAL_WORD = "internal/"
ADR_WORD = "ADR-"
# A word every kind's match holds, and the words of the checks that read the tree
# (INTERNAL, ADR, MENTION); a spelling without one is not searched.
TRIGGER = re.compile(
    "|".join(dict.fromkeys(w for _, _, words in KINDS for w in words))
    + f"|{INTERNAL_WORD}|{ADR_WORD}|{REFERENCE_IMPLEMENTATION}",
    re.IGNORECASE,
)
# A cited decision, in its own letter case, so a file name such as adr-001-x.md is not one.
ADR = re.compile(r"(?<![\w-])" + ADR_WORD + r"([0-9]{3})(?![0-9])")
ARCHITECTURE = "docs/architecture/"
ADR_INDEX = ARCHITECTURE + "README.md"
# A decision file, in its own letter case: here as a tracked path, or below the ref of an
# index link.
ADR_FILE = re.compile(re.escape(ARCHITECTURE) + r"adr-([0-9]{3})-[\w.-]+\.md")
GITHUB = "github.com"
RELEASE_TAG = re.compile(RELEASE)
SPLIT_WINDOW = 64
# A comment marker that opens the second line of a split key; it is not part of the key.
CONTINUATION = re.compile(r"^\s*(?://+|#+|\*+|--)\s*")
INTERNAL = re.compile(BARE + INTERNAL_WORD + r"([a-z0-9_]+)")
SDK_INTERNAL = "sdk/go/internal/"
BINARY_PROBE = 8000


class Tree(NamedTuple):
    """What the tree holds that some references are checked against."""

    # The packages under sdk/go/internal that hold a tracked file.
    internal: frozenset[str]
    # The decision numbers a reader can open: a file in docs/architecture, or an
    # index entry that links its file on github.com at a release tag.
    adrs: frozenset[str]
    # The releases the index links; one, when the tree is consistent.
    releases: frozenset[str]


def read_index(paths: list[str]) -> tuple[frozenset[str], frozenset[str]]:
    """Return the decision numbers a reader can open, and the releases the index links."""
    local = {m[1] for p in paths if (m := ADR_FILE.fullmatch(p))}
    index = text_of(ADR_INDEX) if ADR_INDEX in paths else None
    pinned = [entry for url in repository_urls(index or "") if (entry := index_entry(url))]
    return frozenset(local | {n for _, n in pinned}), frozenset(r for r, _ in pinned)


def index_entry(url: str) -> tuple[str, str] | None:
    """Return the release and decision number an index link opens, or None.

    The link must be a GitHub file view: host github.com, a path that starts with
    the repository's owner and name, then blob/, a release tag, and directly below
    it a docs/architecture/adr-NNN file, in the letter case GitHub serves.
    """
    link = parse_ref(url)
    if link.host != GITHUB or link.before != "/" or link.marker != "blob":
        return None
    if link.ref is None or not RELEASE_TAG.fullmatch(link.ref):
        return None
    m = ADR_FILE.fullmatch("/".join(link.below))
    return (link.ref, m[1]) if m else None


def trimmed(url: str) -> str:
    """Return a URL without a period or colon that ends the sentence around it."""
    return url.rstrip(".:")


class Ref(NamedTuple):
    """How a URL into the repository names its ref.

    `host` is the URL's host, None when it has none. `before` is the path before
    the repository's owner and name ("/" for a link at the root of a host).
    `marker` says where the ref is: the path segment blob, tree or raw as written,
    "@", "ref=", or "" when the URL names no ref. `below` holds the path segments
    after a blob, tree or raw ref.
    """

    host: str | None
    before: str
    marker: str
    ref: str | None
    below: list[str]


def parse_ref(url: str) -> Ref:
    """Return how a URL into the repository names its ref.

    The ref is the path segment after blob/, tree/ or raw/ (in any letter case),
    the part after @ that follows the repository's name, or a ref= query value.
    The path is read as a browser reads it: percent-encoding is decoded and `.`
    and `..` segments are resolved first, so `blob/v1.1.0/../main` names main.
    """
    parts = urlsplit(trimmed(url))
    path = unquote(parts.path)
    path = posixpath.normpath(path) if path else path
    m = MENTION.search(path)
    before = path[: m.start()] if m else ""
    after = path[m.end() :] if m else ""
    if after.startswith("@"):
        return Ref(parts.hostname, before, "@", after[1:].split("/", 1)[0], [])
    rest = [s for s in after.split("/") if s]
    if rest and rest[0].lower() in REF_SEGMENTS:
        ref = rest[1] if len(rest) > 1 else None
        return Ref(parts.hostname, before, rest[0], ref, rest[2:])
    query = parse_qs(parts.query).get("ref")
    if query:
        return Ref(parts.hostname, before, "ref=", query[0], [])
    return Ref(parts.hostname, before, "", None, [])


def is_url(run: str) -> bool:
    """Return whether a run has the shape of a URL: a scheme, a GitHub host, `github:` or an @."""
    return any(mark in run.lower() for mark in ("://", GITHUB + "/", "github:", "@"))


def names_repository(run: str) -> bool:
    """Return whether a run names the repository as a URL, a module source or a coordinate."""
    return bool(MENTION.search(run)) and is_url(run)


def repository_urls(text: str) -> list[str]:
    """Return the runs of `text` that name the repository: a URL, module source or coordinate."""
    return [m[0] for m in URL_RUN.finditer(text) if names_repository(m[0])]


def release_kinds(form: str, tree: Tree) -> set[str]:
    """Return unpinned-link and other-release for the URLs into the repository in `form`."""
    found = set()
    runs = list(URL_RUN.finditer(form))
    for k, run in enumerate(runs):
        text = run[0]
        if not names_repository(text):
            continue
        ref = parse_ref(text).ref
        option = runs[k - 2][0] if k > 1 else ""
        if ref is None and option in BRANCH_OPTIONS:
            ref = runs[k - 1][0]
        if ref is None or not RELEASE_TAG.fullmatch(ref):
            found.add("unpinned-link")
        elif len(tree.releases) == 1 and ref not in tree.releases:
            found.add("other-release")
    return found


def sdk_internal_packages(paths: list[str]) -> frozenset[str]:
    """Return the names of the packages under sdk/go/internal that hold a tracked file."""
    return frozenset(
        p[len(SDK_INTERNAL) :].split("/", 1)[0]
        for p in paths
        if p.startswith(SDK_INTERNAL) and "/" in p[len(SDK_INTERNAL) :]
    )


def link_target(path: str) -> str | None:
    """Return a tracked symbolic link's target, which is what git stores, or None."""
    link = REPO_ROOT / path
    return str(link.readlink()) if link.is_symlink() else None


def text_of(path: str) -> str | None:
    """Return a file's text, or None for a binary file or one missing from the tree.

    main reads a tracked symbolic link's target through link_target instead.
    """
    try:
        data = (REPO_ROOT / path).read_bytes()
    except (FileNotFoundError, IsADirectoryError):
        return None
    if data.startswith(UTF16_BOMS):
        return data.decode("utf-16", errors="replace")
    if b"\0" in data[:BINARY_PROBE]:
        return None
    return data.decode("utf-8", errors="replace")


def spellings(line: str) -> tuple[str, ...]:
    """Return the distinct spellings of `line` that could hold a reference.

    They are `line` as it is, normalized, and normalized with `*`, `_` and `\\`
    dropped; a spelling with no word any kind starts from is left out, so most
    lines cost one search.
    """
    normal = (html.unescape(line) if "&" in line else line).translate(DASHES)
    forms = dict.fromkeys((line, normal, normal.translate(HIDING)))
    return tuple(form for form in forms if TRIGGER.search(form))


def kinds_in(line: str, tree: Tree) -> list[str]:
    """Return the kinds any spelling of `line` matches: those of KINDS in order, then
    service-path for an `internal/` package sdk/go/internal does not hold, adr for a
    decision a reader cannot open, and unpinned-link and other-release for the URLs
    into the reference implementation.
    """
    forms = spellings(line)
    found = [kind for kind, pattern, _ in KINDS if any(pattern.search(form) for form in forms)]
    foreign = any(m[1] not in tree.internal for form in forms for m in INTERNAL.finditer(form))
    if "service-path" not in found and foreign:
        found.append("service-path")
    if any(m[1] not in tree.adrs for form in forms for m in ADR.finditer(form)):
        found.append("adr")
    found += sorted(set().union(*(release_kinds(form, tree) for form in forms)))
    return found


def split_kinds(line: str, following: str) -> list[str]:
    """Return the joinable kinds a match across the end of `line` and the start of
    `following` finds. A key, a task id or a name is short, so SPLIT_WINDOW characters
    of each side hold it; a comment marker that opens `following` is left out.

    A match counts only when it spans the break and its part on the first line is
    not a whole key, task id or name itself, so a key that ends a line is not joined
    to the next line's first word.
    """
    tail = line.rstrip()[-SPLIT_WINDOW:]
    head = CONTINUATION.sub("", following, count=1).lstrip()[:SPLIT_WINDOW]
    if not tail or not head or (head.startswith("-") and not tail.endswith("-")):
        # A line that starts with a minus or a list dash starts a new phrase.
        return []
    joined, cut = tail + head, len(tail)
    joinable = [(kind, pattern) for kind, pattern, _ in KINDS if kind in JOINABLE]
    found = []
    for kind, pattern in joinable:
        for m in pattern.finditer(joined):
            spans = m.start() < cut < m.end()
            if spans and not any(p.fullmatch(joined, m.start(), cut) for _, p in joinable):
                found.append(kind)
                break
    return found


def references(text: str, tree: Tree) -> list[tuple[str, int]]:
    """Return the (kind, 1-based line number) of each reference in `text`.

    Lines are counted at each newline, as the ratchet counts them.
    """
    numbered = lines(text)
    found = []
    for number, line in enumerate(numbered, start=1):
        following = numbered[number] if number < len(numbered) else ""
        kinds = dict.fromkeys(kinds_in(line, tree) + split_kinds(line, following))
        found += [(kind, number) for kind in kinds]
    return found


def main() -> int:
    """Print one row per reference in a tracked path or a tracked text file."""
    paths = tracked()
    tree = Tree(sdk_internal_packages(paths), *read_index(paths))
    if len(tree.releases) > 1:
        print(row(ADR_INDEX, "other-release", "the index links more than one release"))
    for path in paths:
        for kind in kinds_in(path, tree):
            print(row(path, kind, "private reference in the path"))
        target = link_target(path)
        if target is not None:
            # The ratchet reads a named line through the link, so a link's row is about the file.
            for kind in kinds_in(target, tree):
                print(row(path, kind, "private reference in the link target"))
            continue
        text = text_of(path)
        if text is None:
            continue
        for kind, number in references(text, tree):
            print(row(path, kind, "private reference", line=number))
    return 0


if __name__ == "__main__":
    sys.exit(main())
