"""The Python signed-URL verifier's own verdict, on the URLs of the signed-URL corpus.

These tests take a row's URL and key as inputs and verify it under another clock or
another resolver than the row's. They check this port's verdict there, not the row's
recorded outcome: the replay in test_signedurl_pop_parity.py does that. The Go verifier
takes a key, not a resolver, and returns no verdict fields on a refusal, so no row
records what these tests check. Rows come from ``cases_with_outcome``, which leaves out
a row this port's expected-failure file lists.
"""

from __future__ import annotations

from typing import Any

import pytest
from conftest import GO_TESTDATA, load_json
from corpus_harness import ACCEPTED, cases_with_outcome, outcome_of
from resolvers_harness import RecordingKeyResolver

from fora_sdk.b64 import b64url_decode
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
    # The tests below take their rows from these three selections.
    assert any(p.values[1]["agent_id"] for p in _ACCEPTED_ROWS)
    assert _EXPIRED_ROWS
    assert "refused:signature_mismatch" in {p.values[1]["outcome"] for p in _REFUSED_BEFORE_EXPIRY}


@pytest.mark.parametrize(("pointer", "vector"), _REFUSED_BEFORE_EXPIRY)
def test_a_url_refused_before_expiry_keeps_its_refusal_past_its_exp(
    pointer: str, vector: dict[str, Any]
) -> None:
    # Expiry is checked last, so a refusal by an earlier check does not become expired.
    pub = b64url_decode(str(vector["pub_b64url"]))
    kid = vector["kid"]
    result = verify_ed25519_signed_url(
        str(vector["signed_url"]),
        now=_PAST_EXP,
        resolve_key=lambda claimed: pub if claimed == kid else None,
    )
    assert outcome_of(result.valid, result.reason) == vector["outcome"], pointer


@pytest.mark.parametrize(("pointer", "vector"), _ACCEPTED_ROWS)
def test_an_accepted_url_past_its_exp_is_expired_and_carries_kid_and_agent_id(
    pointer: str, vector: dict[str, Any]
) -> None:
    pub = b64url_decode(str(vector["pub_b64url"]))
    result = verify_ed25519_signed_url(
        str(vector["signed_url"]), now=_PAST_EXP, resolve_key=lambda _kid: pub
    )
    assert (result.reason, result.expired) == ("expired", True), pointer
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
