"""The Python signed-URL verifier's verdict on the signed-URL corpus URLs."""

from __future__ import annotations

from typing import Any

import pytest
from conftest import GO_TESTDATA, load_json
from corpus_harness import ACCEPTED, cases_with_outcome, outcome_of
from resolvers_harness import RecordingKeyResolver, verify_signedurl_row

from fora_sdk.signedurl import verify_ed25519_signed_url

_ROWS = load_json(GO_TESTDATA / "signedurl-vectors.json")
_ACCEPTED_ROWS = cases_with_outcome("signedurl", _ROWS, ACCEPTED)
_EXPIRED_ROWS = cases_with_outcome("signedurl", _ROWS, "refused:expired")
_REFUSED_BEFORE_EXPIRY = [
    case
    for outcome in sorted({str(row["outcome"]) for row in _ROWS} - {ACCEPTED, "refused:expired"})
    for case in cases_with_outcome("signedurl", _ROWS, outcome)
]
# A clock past the exp of every row.
_PAST_EXP = max(int(row["exp_unix"]) for row in _ROWS) + 1


def test_the_rows_hold_a_bound_accepted_url_an_expired_url_and_a_signature_mismatch() -> None:
    assert any(p.values[1]["agent_id"] for p in _ACCEPTED_ROWS)
    assert _EXPIRED_ROWS
    assert "refused:signature_mismatch" in {p.values[1]["outcome"] for p in _REFUSED_BEFORE_EXPIRY}


@pytest.mark.parametrize(("pointer", "vector"), _REFUSED_BEFORE_EXPIRY)
def test_a_url_refused_before_expiry_keeps_its_refusal_past_its_exp(
    pointer: str, vector: dict[str, Any]
) -> None:
    result = verify_signedurl_row(vector, _PAST_EXP)
    assert outcome_of(result.valid, result.reason) == vector["outcome"], pointer
    assert result.expired is False


@pytest.mark.parametrize(("pointer", "vector"), _ACCEPTED_ROWS)
def test_an_accepted_url_carries_kid_and_agent_id_at_its_clock_and_past_its_exp(
    pointer: str, vector: dict[str, Any]
) -> None:
    accepted = verify_signedurl_row(vector, int(vector["now_unix"]))
    expired = verify_signedurl_row(vector, _PAST_EXP)
    assert (accepted.valid, expired.reason, expired.expired) == (True, "expired", True), pointer
    for result in (accepted, expired):
        assert result.kid == vector["kid"]
        assert result.agent_id == (vector["agent_id"] or None)


@pytest.mark.parametrize(("pointer", "vector"), _EXPIRED_ROWS)
def test_an_expired_url_whose_kid_resolves_to_no_key_is_a_signature_mismatch(
    pointer: str, vector: dict[str, Any]
) -> None:
    resolver = RecordingKeyResolver(lambda _kid: None)
    result = verify_ed25519_signed_url(
        str(vector["signed_url"]), now=int(vector["now_unix"]), resolve_key=resolver
    )
    assert resolver.asked == [vector["kid"]], pointer
    assert outcome_of(result.valid, result.reason) == "refused:signature_mismatch"
    assert result.expired is False


class _ResolverDownError(Exception):
    pass


def _resolver_down(_kid: str | None) -> bytes | None:
    raise _ResolverDownError


@pytest.mark.parametrize(("pointer", "vector"), _EXPIRED_ROWS)
def test_an_expired_url_raises_what_its_resolver_raises(
    pointer: str, vector: dict[str, Any]
) -> None:
    resolver = RecordingKeyResolver(_resolver_down)
    with pytest.raises(_ResolverDownError):
        verify_ed25519_signed_url(
            str(vector["signed_url"]), now=int(vector["now_unix"]), resolve_key=resolver
        )
    assert resolver.asked == [vector["kid"]], pointer
