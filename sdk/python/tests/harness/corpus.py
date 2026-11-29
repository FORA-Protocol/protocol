"""The corpus locations, the corpus reader and the replay helpers of ADR-002.

The parity suites assert sdk/python's `fora_sdk` L1 helpers against the SHARED
Go-oracle vectors (never against copied app fixtures — Core Invariant). This
module centralizes the on-disk locations of those shared corpora so every suite
resolves them the same way, mirroring the sdk/ts sibling's relative-path imports
(`../../go/helpers/testdata/*.json`, `../../../conformance/corpus/crossfield.json`).

A replay loads its corpus by the corpus file's own path, takes one case per row from
:func:`cases`, which names the row by its pointer (``<corpus>#<row>``, rule 5), and
compares the outcome its SDK reports (:func:`outcome_of`, rule 3) with the one
:func:`expected_outcome` returns for that pointer: the outcome this port's
expected-failure file records for the row, or else the row's own (rule 6).

The registry, ``sdk/parity/corpora.json``, names each corpus's file, list and row key, and
this port's expected-failure file; this module reads all of them from it. :func:`cases`
refuses a row that is not a row of the corpus the registry names, so a replay cannot
name its rows under another corpus. It imports nothing from ``fora_sdk``, so it never
masks the module-missing failure a suite is meant to surface.
"""

from __future__ import annotations

import functools
import json
import pathlib
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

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


def load_json(path: pathlib.Path) -> Any:
    """Read+parse a shared corpus/vector file. Fails the test if it is absent.

    A missing vector file is a legitimate TDD-red signal for the two vectors the
    Go emitter has not yet produced (sign-request-vectors.json,
    acceptance-vectors.json); pytest surfaces the FileNotFoundError as a failure.
    """
    return json.loads(path.read_text())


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
    """Return the row whose ``name`` is ``name``; fail the test when no row has it."""
    for row in rows:
        if row["name"] == name:
            return row
    raise AssertionError(f"missing vector {name}")


def missing_labels(rows: Sequence[Mapping[str, Any]], required: Iterable[str]) -> list[str]:
    """Return the labels in ``required`` that no row carries, in ``required``'s order."""
    labels = {row["label"] for row in rows}
    return [label for label in required if label not in labels]
