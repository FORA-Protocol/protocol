"""A verifier refuses an acceptance that names an empty requester.

fora.proto: "A signer refuses to sign bytes that name an empty requester, and a verifier
refuses an acceptance whose canonical bytes name one, even when the signature over those
bytes verifies." The SDK ships no signer that skips the first refusal, so the rows come
from the ``refused`` lists of the shared corpora, which record the canonical bytes and a
signature that verifies over them. The harness renders the same bytes from RFC 8785 alone,
which shows the recorded bytes are what an acceptance with that requester canonicalizes to.
"""

from __future__ import annotations

from typing import Any

import pytest
from harness.acceptance import (
    acceptance_payload_any_requester,
    assert_recorded_signature_verifies,
    offer_input,
    request_acceptance_payload_any_requester,
    request_input,
    sign_any_requester,
)
from harness.corpus import GO_TESTDATA, load_json

from fora_sdk.core import (
    jcs_acceptance_payload,
    jcs_request_acceptance_payload,
    sign_offer_acceptance_jcs,
    sign_request_acceptance_jcs,
    verify_offer_acceptance_jcs,
    verify_request_acceptance_jcs,
)

_OFFER = load_json(GO_TESTDATA / "acceptance-vectors.json")
_REQUEST = load_json(GO_TESTDATA / "request-acceptance-vectors.json")


@pytest.mark.parametrize("row", _OFFER["refused"], ids=[r["name"] for r in _OFFER["refused"]])
def test_a_refused_offer_acceptance_is_refused_by_the_signer_and_the_verifier(
    row: dict[str, Any],
) -> None:
    fields = offer_input(row)
    seed = bytes.fromhex(row["seed_hex"])
    payload = acceptance_payload_any_requester(**fields)

    assert payload == row["canonical_jcs"].encode()
    assert sign_any_requester(seed, payload) == (row["signature_hex"], "EdDSA")
    assert_recorded_signature_verifies(row)
    with pytest.raises(ValueError, match="empty requester"):
        jcs_acceptance_payload(**fields)
    with pytest.raises(ValueError, match="empty requester"):
        sign_offer_acceptance_jcs(seed=seed, **fields)
    with pytest.raises(ValueError, match="empty requester"):
        verify_offer_acceptance_jcs(
            pubkey_b64=row["pubkey_b64"], signature_hex=row["signature_hex"], **fields
        )


@pytest.mark.parametrize("row", _REQUEST["refused"], ids=[r["name"] for r in _REQUEST["refused"]])
def test_a_refused_request_acceptance_is_refused_by_the_signer_and_the_verifier(
    row: dict[str, Any],
) -> None:
    fields = request_input(row)
    seed = bytes.fromhex(row["seed_hex"])
    payload = request_acceptance_payload_any_requester(**fields)

    assert payload == row["canonical_jcs"].encode()
    assert sign_any_requester(seed, payload) == (row["signature_hex"], "EdDSA")
    assert_recorded_signature_verifies(row)
    with pytest.raises(ValueError, match="empty requester"):
        jcs_request_acceptance_payload(**fields)
    with pytest.raises(ValueError, match="empty requester"):
        sign_request_acceptance_jcs(seed=seed, **fields)
    assert not verify_request_acceptance_jcs(
        pubkey_b64=row["pubkey_b64"], signature_hex=row["signature_hex"], **fields
    )


def test_the_refused_rows_cover_both_requester_fields() -> None:
    for doc in (_OFFER, _REQUEST):
        assert {row["empty"] for row in doc["refused"]} == {"requester_id", "requester_domain"}


@pytest.mark.parametrize("row", _OFFER["vectors"], ids=[r["name"] for r in _OFFER["vectors"]])
def test_the_harness_bytes_are_the_signers_on_a_named_requester(row: dict[str, Any]) -> None:
    fields = offer_input(row)
    assert acceptance_payload_any_requester(**fields) == jcs_acceptance_payload(**fields)


@pytest.mark.parametrize("row", _REQUEST["vectors"], ids=[r["name"] for r in _REQUEST["vectors"]])
def test_the_harness_request_bytes_are_the_signers_on_a_named_requester(
    row: dict[str, Any],
) -> None:
    fields = request_input(row)
    assert request_acceptance_payload_any_requester(**fields) == (
        jcs_request_acceptance_payload(**fields)
    )
