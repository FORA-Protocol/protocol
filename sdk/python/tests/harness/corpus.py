"""The corpus locations and reader, the replay helpers of ADR-002, and the source walk the
structural guards share."""

from __future__ import annotations

import functools
import json
import pathlib
import re
from typing import TYPE_CHECKING, Any

import pytest

from fora_sdk import refusal_reason

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence

# sdk/python/tests/harness/corpus.py -> repo root is parents[4]
# (harness -> tests -> python -> sdk -> <repo root>).
REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]

GO_TESTDATA = REPO_ROOT / "sdk" / "go" / "helpers" / "testdata"
# The fetching resolvers (WBA / well-known / endpoint) and their SSRF + revocation
# corpora live in the sdk/go/resolvers L2 package (the I/O layer, extracted from
# helpers). GO_TESTDATA stays the L1 crypto-vector home; this is its L2 sibling.
GO_RESOLVERS_TESTDATA = REPO_ROOT / "sdk" / "go" / "resolvers" / "testdata"
# The transport tier's corpus home. A corpus lives with the tier that can produce it,
# and the Connect error envelope can only be captured from a real connect-go handler —
# which neither helpers nor resolvers may import, since both are Connect-free by
# contract. Third home, same rules: emitted by Go, replayed by all three.
GO_CONNECT_TESTDATA = REPO_ROOT / "sdk" / "go" / "connect" / "testdata"
# The signing transport's corpus home. The signing window is a core face (core.Window,
# core.NewSigningTransport), and helpers may not import core, so its corpus is emitted
# from sdk/go/core. Fourth home, same rules.
GO_CORE_TESTDATA = REPO_ROOT / "sdk" / "go" / "core" / "testdata"
CONFORMANCE_CORPUS = REPO_ROOT / "conformance" / "corpus"
TS_SDK = REPO_ROOT / "sdk" / "ts"
TS_PACKAGE = TS_SDK / "package.json"
SYMBOL_MAP = REPO_ROOT / "sdk" / "parity" / "symbol-map.json"
PARITY_MATRIX = REPO_ROOT / "docs" / "sdk-parity-matrix.md"


def load_json(path: pathlib.Path) -> Any:
    """Read and parse the UTF-8 JSON file at ``path``."""
    return json.loads(path.read_text(encoding="utf-8"))


#: The outcome of a call that did not refuse.
ACCEPTED = "accepted"


@functools.cache
def _registry() -> dict[str, Any]:
    registry: dict[str, Any] = load_json(REPO_ROOT / "sdk" / "parity" / "corpora.json")
    return registry


@functools.cache
def _expected_failures() -> dict[str, str]:
    """This port's expected-failure entries, as row pointer -> the outcome it gives today."""
    entries = load_json(REPO_ROOT / _registry()["expected_failures"]["python"])["entries"]
    return {str(e["row"]): str(e["outcome"]) for e in entries}


def _registered_rows(corpus: str) -> dict[str, Any]:
    """The rows of ``corpus``, a registry id, read from the file and list the registry
    names, keyed by the registry's row key."""
    entry = _registry()["corpora"][corpus]
    doc = load_json(REPO_ROOT / entry["file"])
    rows = doc[entry["list"]] if entry["list"] else doc
    return {str(row[entry["row_key"]]): row for row in rows}


def outcome_of(accepted: bool, reason: str | None) -> str:
    """Return the corpus outcome of a call that accepted, or refused for ``reason``, the
    token the SDK reported. A refusal without a token renders as ``refused:``, which
    matches no row."""
    return ACCEPTED if accepted else f"refused:{reason or ''}"


def refusal_outcome(exc: BaseException | None) -> str:
    """``exc`` as a row records it: :func:`outcome_of` with the token
    :func:`fora_sdk.refusal_reason` reads from its cause chain, or ``accepted`` when there
    is none, so a call that returned and a failure that is not a refusal both render as
    ``accepted``."""
    reason = refusal_reason(exc)
    return outcome_of(not reason, reason)


def row_refusal(row: Mapping[str, Any]) -> str:
    """The refusal token a corpus row's ``outcome`` records: "" for ``accepted``, the
    token for ``refused:<token>``. ADR-002 holds the format."""
    outcome = str(row["outcome"])
    if outcome == ACCEPTED:
        return ""
    token = outcome.removeprefix("refused:")
    assert outcome.startswith("refused:") and token, outcome
    return token


def cases(corpus: str, rows: Sequence[Mapping[str, Any]]) -> list[Any]:
    """Return one ``pytest.param(pointer, row)`` per row of ``corpus``, a registry id,
    with the pointer as the test id, so the test id and the lookup key are one value.

    Each row must be a row of the corpus the registry names for ``corpus``, so rows
    loaded from another file fail here instead of being named under the wrong corpus."""
    row_key = _registry()["corpora"][corpus]["row_key"]
    registered = _registered_rows(corpus)
    params = []
    for row in rows:
        name = str(row[row_key])
        pointer = f"{corpus}#{name}"
        if registered.get(name) != row:
            raise ValueError(f"{pointer} is not a row of the corpus the registry names")
        params.append(pytest.param(pointer, row, id=pointer))
    return params


def cases_with_outcome(
    corpus: str,
    rows: Sequence[Mapping[str, Any]],
    outcome: str,
    entries: Mapping[str, str] | None = None,
) -> list[Any]:
    """Return the :func:`cases` of ``rows`` whose ``outcome`` is ``outcome`` and for which
    :func:`own_result_applies` holds with ``entries``.

    A row this port lists as an expected failure is therefore left out of its sign
    parity too."""
    return [
        case
        for case in cases(corpus, rows)
        if case.values[1]["outcome"] == outcome and own_result_applies(case.values[0], entries)
    ]


def expected_outcome(pointer: str, outcome: str, entries: Mapping[str, str] | None = None) -> str:
    """Return the outcome a replay asserts for the row at ``pointer``: the outcome the
    expected-failure ``entries`` record for it, or else the row's own ``outcome``. So a
    listed row fails when it starts passing and when it fails differently. ``entries``
    defaults to this port's expected-failure file."""
    listed = _expected_failures() if entries is None else entries
    return listed.get(pointer, outcome)


def own_result_applies(pointer: str, entries: Mapping[str, str] | None = None) -> bool:
    """Return whether the row's own result columns apply: they do unless the
    expected-failure ``entries`` list the row, whose entry records only an outcome.
    ``entries`` defaults to this port's expected-failure file."""
    listed = _expected_failures() if entries is None else entries
    return pointer not in listed


def row_named(rows: Sequence[Mapping[str, Any]], name: str) -> Any:
    """Return the row whose ``name`` is ``name``; fail the test unless exactly one row
    has it."""
    found = [row for row in rows if row["name"] == name]
    assert len(found) == 1, f"{len(found)} vectors named {name}"
    return found[0]


def missing_labels(rows: Sequence[Mapping[str, Any]], required: Iterable[str]) -> list[str]:
    """Return the labels in ``required`` that no row carries, in ``required``'s order."""
    labels = {row["label"] for row in rows}
    return [label for label in required if label not in labels]


_ADDRESS_ROWS = load_json(GO_RESOLVERS_TESTDATA / "ssrf-address-vectors.json")["vectors"]

#: Every refused row of the shared address corpus, ``ssrf-address-vectors.json``, which the
#: Go oracle emits: ``name``, ``addr`` and ``outcome``. They are replayed through the
#: guarded clients.
RESERVED_ROWS = [v for v in _ADDRESS_ROWS if v["outcome"] != ACCEPTED]

#: Every accepted row of the shared address corpus, in the same form: a public address a
#: guarded client would dial, so it is replayed at the classifier.
ACCEPTED_ROWS = [v for v in _ADDRESS_ROWS if v["outcome"] == ACCEPTED]


#: Every row of the shared redirect-depth corpus, ``ssrf-redirect-vectors.json``, which the
#: Go oracle emits: a chain of ``hops`` redirects, and the guarded client's outcome for it.
REDIRECT_CHAINS = load_json(GO_RESOLVERS_TESTDATA / "ssrf-redirect-vectors.json")["vectors"]

#: The longest chain the redirect-depth corpus follows: the redirect cap.
REDIRECT_CAP = max(v["hops"] for v in REDIRECT_CHAINS if v["outcome"] == ACCEPTED)


def url_host(addr: str) -> str:
    """``addr`` as the host of a URL: an IPv6 literal is bracketed, and a zone in it is
    written the RFC 6874 way, its "%" escaped as "%25"."""
    return f"[{addr.replace('%', '%25')}]" if ":" in addr else addr


def _exempt(exemptions: Mapping[str, str], path: str) -> str | None:
    """The pattern of ``exemptions`` that covers ``path``, or None. Each key is a regular
    expression over the slash-separated path relative to a structural guard's root."""
    return next((p for p in exemptions if re.search(p, path)), None)


def scan(
    root: pathlib.Path, exemptions: Mapping[str, str], findings: Callable[[str], list[str]]
) -> tuple[dict[str, list[str]], set[str]]:
    """The walk the structural guards share (``test_guards_no_environment_reads.py``,
    ``test_guards_no_sdk_patching.py``), so both apply one exemption rule: the findings of
    each ``.py`` file under ``root`` that no exemption covers, keyed by its relative path,
    and the patterns of the exemptions that covered no file. ``findings`` maps a file's
    source to what the guard finds in it."""
    sources = sorted(root.rglob("*.py"))
    assert sources, f"no source file under {root}; the guard would check nothing"
    used: set[str] = set()
    offenders: dict[str, list[str]] = {}
    for path in sources:
        relative = path.relative_to(root).as_posix()
        if (pattern := _exempt(exemptions, relative)) is not None:
            used.add(pattern)
        elif found := findings(path.read_text(encoding="utf-8")):
            offenders[relative] = found
    return offenders, set(exemptions) - used
