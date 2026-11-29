"""The corpus harness decides what a replay asserts; these tests pin those decisions.

A replay passes through ``corpus_harness`` for every row, so a harness that ignored an
expected-failure entry, or compared a listed row's own result columns, would let every
replay pass. Each test drives one decision with an entry map it supplies.
"""

from __future__ import annotations

import pytest
from conftest import GO_TESTDATA, load_json
from corpus_harness import ACCEPTED, cases, expected_outcome, outcome_of, own_result_applies

_ENTRIES = {"signedurl#expired": "refused:signature_mismatch"}


def test_a_listed_row_asserts_its_entry_and_not_its_own_result() -> None:
    assert expected_outcome("signedurl#expired", "refused:expired", _ENTRIES) == (
        "refused:signature_mismatch"
    )
    assert own_result_applies("signedurl#expired", _ENTRIES) is False


def test_an_unlisted_row_asserts_its_own_outcome_and_result() -> None:
    assert expected_outcome("signedurl#missing_sig", "refused:missing_sig", _ENTRIES) == (
        "refused:missing_sig"
    )
    assert own_result_applies("signedurl#missing_sig", _ENTRIES) is True


def test_outcome_of_renders_the_one_format() -> None:
    assert outcome_of(True, None) == ACCEPTED
    assert outcome_of(False, "expired") == "refused:expired"
    assert outcome_of(False, None) == "refused:"


def test_cases_names_each_row_by_its_pointer() -> None:
    rows = load_json(GO_TESTDATA / "signedurl-vectors.json")
    pointers = [p.values[0] for p in cases("signedurl", rows)]
    assert pointers == [f"signedurl#{row['name']}" for row in rows]


def test_cases_refuses_rows_of_another_corpus() -> None:
    rows = load_json(GO_TESTDATA / "pop-vectors.json")
    with pytest.raises(ValueError, match="is not a row of the corpus the registry names"):
        cases("signedurl", rows)
