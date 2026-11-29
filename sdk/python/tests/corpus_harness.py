"""The conformance-corpus replay helpers every Python parity suite shares (ADR-002).

A replay loads its corpus by the corpus file's own path, takes one case per row from
:func:`cases`, which names the row by its pointer (``<corpus>#<row>``, rule 5), and
compares the outcome its SDK reports (:func:`outcome_of`, rule 3) with the one
:func:`expected_outcome` returns for that pointer: the outcome this port's
expected-failure file records for the row, or else the row's own (rule 6). A listed row
records only an outcome, so the replay checks the row's other result columns only when
:func:`own_result_applies`.

The registry, ``sdk/parity/corpora.json``, names each corpus's row key and this port's
expected-failure file; this module reads both from it. It imports nothing from
``fora_sdk``, so it never masks the module-missing failure a suite is meant to surface.
"""

from __future__ import annotations

import functools
import json
import pathlib
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

# sdk/python/tests/corpus_harness.py -> repo root is parents[3].
_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
_REGISTRY = _REPO_ROOT / "sdk" / "parity" / "corpora.json"

#: The outcome of a call that did not refuse.
ACCEPTED = "accepted"


@functools.cache
def _registry() -> dict[str, Any]:
    registry: dict[str, Any] = json.loads(_REGISTRY.read_text())
    return registry


@functools.cache
def _expected_failures() -> dict[str, str]:
    """This port's expected-failure entries, as row pointer -> the outcome it gives today."""
    path = _REPO_ROOT / _registry()["expected_failures"]["python"]
    entries = json.loads(path.read_text())["entries"]
    return {str(e["row"]): str(e["outcome"]) for e in entries}


def outcome_of(accepted: bool, reason: str | None) -> str:
    """Return the corpus outcome of a call that accepted, or refused for ``reason``, the
    token the SDK reported. A refusal without a token renders as ``refused:``, which
    matches no row."""
    return ACCEPTED if accepted else f"refused:{reason or ''}"


def cases(corpus: str, rows: Sequence[Mapping[str, Any]]) -> list[Any]:
    """Return one ``pytest.param(pointer, row)`` per row of ``corpus``, a registry id,
    with the pointer as the test id, so the test id and the lookup key are one value.
    The row's name is read from the registry's ``row_key`` for that corpus."""
    row_key = _registry()["corpora"][corpus]["row_key"]
    params = []
    for row in rows:
        pointer = f"{corpus}#{row[row_key]}"
        params.append(pytest.param(pointer, row, id=pointer))
    return params


def expected_outcome(pointer: str, outcome: str) -> str:
    """Return the outcome a replay asserts for the row at ``pointer``: the outcome this
    port's expected-failure file records for it, or else the row's own ``outcome``. So
    a listed row fails when it starts passing and when it fails differently."""
    return _expected_failures().get(pointer, outcome)


def own_result_applies(pointer: str) -> bool:
    """Return whether the row's own result columns apply to this port: they do unless
    the expected-failure file lists the row, whose entry records only an outcome."""
    return pointer not in _expected_failures()
