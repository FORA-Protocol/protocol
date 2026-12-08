"""Money parity (Python side).

Mirrors the sdk/ts sibling sdk/ts/tests/money.parity.test.ts.

``fora_sdk.money.canonicalize_money`` MUST reproduce the sdk/go oracle
byte-for-byte. The shared vectors at sdk/go/helpers/testdata/money-vectors.json
carry {input, canonical, valid} derived from Go CanonicalizeMoney (Parse+Format).

The load-bearing cases: Go drops leading zeros (007→7, 00.5→0.5,
0010.20→10.2, 000→0) AND never emits scientific notation for a high-precision
small fraction (0.0000001 stays plain — where str(Decimal('0.0000001')) would
give '1E-7'). The Python face MUST use plain formatting (format(d,'f')), not
str(d). Invalid inputs (empty, negative, leading '+', '1e3', '.5') MUST raise.

RED now purely because ``fora_sdk.money`` does not exist yet (collection error).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import ACCEPTED, GO_TESTDATA, load_json, row_refusal

if TYPE_CHECKING:
    from harness.refusals import RefusedMatcher

# RED: sdk/python/fora_sdk/money.py does not exist yet (TDD red — missing face).
from fora_sdk.money import canonicalize_money

_VECTORS = load_json(GO_TESTDATA / "money-vectors.json")["vectors"]
_VALID = [v for v in _VECTORS if v["outcome"] == ACCEPTED]
_INVALID = [v for v in _VECTORS if v["outcome"] != ACCEPTED]


def test_money_vector_set_nonempty() -> None:
    assert len(_VALID) > 0
    assert len(_INVALID) > 0


@pytest.mark.parametrize("vector", _VALID, ids=[v["name"] for v in _VALID])
def test_canonicalize_matches_go_oracle(vector: dict[str, Any]) -> None:
    assert canonicalize_money(vector["input"]) == vector["canonical"]


@pytest.mark.parametrize("vector", _INVALID, ids=[v["name"] for v in _INVALID])
def test_canonicalize_rejects_invalid_wire_money(
    vector: dict[str, Any], refused: RefusedMatcher
) -> None:
    with refused(row_refusal(vector), error=ValueError):
        canonicalize_money(vector["input"])
