"""The corpus harness decides what a replay asserts; these tests pin those decisions.

If the harness ignored an expected-failure entry, a replay would assert the row's own
outcome; if it compared a listed row's own result columns, a correct entry would fail.
"""

from __future__ import annotations

import pytest
from harness.corpus import (
    ACCEPTED,
    GO_RESOLVERS_TESTDATA,
    GO_TESTDATA,
    call_outcome,
    cases,
    cases_with_outcome,
    expected_outcome,
    load_json,
    outcome_of,
    own_result_applies,
    refusal_outcome,
    row_named,
)

from fora_sdk import RefusalError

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


def _raise(exc: Exception) -> None:
    raise exc


def test_any_failure_is_a_refusal_and_one_with_no_token_matches_no_row() -> None:
    refusal = RefusalError("expired", "the key's window has ended")
    plain = TypeError("not a refusal")
    assert refusal_outcome(None) == ACCEPTED
    assert refusal_outcome(refusal) == "refused:expired"
    assert refusal_outcome(plain) == "refused:"
    assert call_outcome(lambda: 7) == (ACCEPTED, 7, None)
    assert call_outcome(lambda: _raise(refusal)) == ("refused:expired", None, refusal)
    assert call_outcome(lambda: _raise(plain)) == ("refused:", None, plain)


def test_cases_names_each_row_by_its_pointer() -> None:
    rows = load_json(GO_TESTDATA / "signedurl-vectors.json")
    pointers = [p.values[0] for p in cases("signedurl", rows)]
    assert pointers == [f"signedurl#{row['name']}" for row in rows]


def test_cases_with_outcome_keeps_the_unlisted_rows_with_that_outcome() -> None:
    rows = load_json(GO_TESTDATA / "signedurl-vectors.json")
    refused_expired = [f"signedurl#{r['name']}" for r in rows if r["outcome"] == "refused:expired"]
    assert "signedurl#expired" in refused_expired
    kept = [p.values[0] for p in cases_with_outcome("signedurl", rows, "refused:expired", _ENTRIES)]
    assert kept == [p for p in refused_expired if p != "signedurl#expired"]


def test_cases_names_a_row_by_the_registry_row_key_when_that_key_is_not_name() -> None:
    # active-ed25519-key rows carry no name: the registry keys them by label.
    rows = load_json(GO_RESOLVERS_TESTDATA / "active-ed25519-key-vectors.json")["vectors"]
    assert not any("name" in row for row in rows)
    pointers = [p.values[0] for p in cases("active-ed25519-key", rows)]
    assert pointers == [f"active-ed25519-key#{row['label']}" for row in rows]


def test_cases_refuses_a_row_of_another_corpus_under_a_shared_name() -> None:
    # pop#expired and signedurl#expired share the name, so only the row's content tells
    # them apart.
    pop_expired = [row_named(load_json(GO_TESTDATA / "pop-vectors.json"), "expired")]
    signedurl_names = {row["name"] for row in load_json(GO_TESTDATA / "signedurl-vectors.json")}
    assert "expired" in signedurl_names
    with pytest.raises(ValueError, match="signedurl#expired is not a row"):
        cases("signedurl", pop_expired)


def test_cases_refuses_rows_of_another_corpus() -> None:
    rows = load_json(GO_TESTDATA / "pop-vectors.json")
    with pytest.raises(ValueError, match="is not a row of the corpus the registry names"):
        cases("signedurl", rows)
