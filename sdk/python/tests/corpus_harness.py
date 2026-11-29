"""The conformance-corpus replay helpers the migrated Python parity suites share (ADR-002).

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
from typing import TYPE_CHECKING, Any

import pytest
from conftest import _REPO_ROOT, load_json

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

#: The outcome of a call that did not refuse.
ACCEPTED = "accepted"


@functools.cache
def _registry() -> dict[str, Any]:
    registry: dict[str, Any] = load_json(_REPO_ROOT / "sdk" / "parity" / "corpora.json")
    return registry


@functools.cache
def _expected_failures() -> dict[str, str]:
    """This port's expected-failure entries, as row pointer -> the outcome it gives today."""
    entries = load_json(_REPO_ROOT / _registry()["expected_failures"]["python"])["entries"]
    return {str(e["row"]): str(e["outcome"]) for e in entries}


def _registered_rows(corpus: str) -> dict[str, Any]:
    """The rows of ``corpus``, a registry id, read from the file and list the registry
    names, keyed by the registry's row key."""
    entry = _registry()["corpora"][corpus]
    doc = load_json(_REPO_ROOT / entry["file"])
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
    """Return :func:`cases` for the rows of ``corpus`` whose own ``outcome`` is ``outcome``
    and that this port's expected-failure ``entries`` do not list. A test that reads a
    row's other columns takes its rows from here, so a listed row is left out of it as
    its own result columns are left out of the replay. ``entries`` defaults to this
    port's expected-failure file."""
    listed = _expected_failures() if entries is None else entries
    row_key = _registry()["corpora"][corpus]["row_key"]
    kept = [
        row
        for row in rows
        if row["outcome"] == outcome and f"{corpus}#{row[row_key]}" not in listed
    ]
    return cases(corpus, kept)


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
