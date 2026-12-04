"""The Python signed-URL verifier's verdict on the signed-URL corpus URLs."""

from __future__ import annotations

from typing import Any

import pytest
from harness.corpus import ACCEPTED, GO_TESTDATA, applying, load_json, outcome_of
from harness.replay import RecordingKeyResolver, verify_signedurl_row

from fora_sdk.signedurl import verify_ed25519_signed_url

_ROWS = load_json(GO_TESTDATA / "signedurl-vectors.json")
_ACCEPTED = applying("signedurl", lambda outcome: outcome == ACCEPTED)
_EXPIRED = applying("signedurl", lambda outcome: outcome == "refused:expired")
_REFUSED_BEFORE_EXPIRY = applying(
    "signedurl", lambda outcome: outcome not in {ACCEPTED, "refused:expired"}
)
# A clock past the exp of every row.
_PAST_EXP = max(int(row["exp_unix"]) for row in _ROWS) + 1


def test_the_rows_hold_a_bound_accepted_url_an_expired_url_and_a_signature_mismatch() -> None:
    assert any(row["agent_id"] for row in _ROWS if _ACCEPTED(row))
    assert any(_EXPIRED(row) for row in _ROWS)
    assert "refused:signature_mismatch" in {
        row["outcome"] for row in _ROWS if _REFUSED_BEFORE_EXPIRY(row)
    }


@pytest.mark.corpus("signedurl", where=_REFUSED_BEFORE_EXPIRY)
def test_a_url_refused_before_expiry_keeps_its_refusal_past_its_exp(
    pointer: str, row: dict[str, Any]
) -> None:
    result = verify_signedurl_row(row, _PAST_EXP)
    assert outcome_of(result.valid, result.reason) == row["outcome"], pointer
    assert result.expired is False


@pytest.mark.corpus("signedurl", where=_ACCEPTED)
def test_an_accepted_url_carries_kid_and_agent_id_at_its_clock_and_past_its_exp(
    pointer: str, row: dict[str, Any]
) -> None:
    accepted = verify_signedurl_row(row, int(row["now_unix"]))
    expired = verify_signedurl_row(row, _PAST_EXP)
    assert (accepted.valid, expired.reason, expired.expired) == (True, "expired", True), pointer
    for result in (accepted, expired):
        assert result.kid == row["kid"]
        assert result.agent_id == (row["agent_id"] or None)


@pytest.mark.corpus("signedurl", where=_EXPIRED)
def test_an_expired_url_whose_kid_resolves_to_no_key_is_a_signature_mismatch(
    pointer: str, row: dict[str, Any]
) -> None:
    resolver = RecordingKeyResolver(lambda _kid: None)
    result = verify_ed25519_signed_url(
        str(row["signed_url"]), now=int(row["now_unix"]), resolve_key=resolver
    )
    assert resolver.asked == [row["kid"]], pointer
    assert outcome_of(result.valid, result.reason) == "refused:signature_mismatch"
    assert result.expired is False


class _ResolverDownError(Exception):
    pass


def _resolver_down(_kid: str | None) -> bytes | None:
    raise _ResolverDownError


@pytest.mark.corpus("signedurl", where=_EXPIRED)
def test_an_expired_url_raises_what_its_resolver_raises(pointer: str, row: dict[str, Any]) -> None:
    resolver = RecordingKeyResolver(_resolver_down)
    with pytest.raises(_ResolverDownError):
        verify_ed25519_signed_url(
            str(row["signed_url"]), now=int(row["now_unix"]), resolve_key=resolver
        )
    assert resolver.asked == [row["kid"]], pointer
