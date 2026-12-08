from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from harness.acceptance import request_input
from harness.corpus import ACCEPTED, GO_TESTDATA, load_json, row_refusal

if TYPE_CHECKING:
    from harness.refusals import RefusedMatcher

from fora_sdk.core import (
    jcs_request_acceptance_payload,
    sign_request_acceptance_jcs,
    verify_request_acceptance_jcs,
)

_DOC = load_json(GO_TESTDATA / "request-acceptance-vectors.json")
_VECTORS = _DOC["vectors"]


@pytest.mark.parametrize("vector", _VECTORS, ids=[v["name"] for v in _VECTORS])
def test_request_acceptance_matches_go_oracle(vector: dict[str, object]) -> None:
    assert vector["outcome"] == ACCEPTED
    kwargs = request_input(vector)
    assert jcs_request_acceptance_payload(**kwargs).decode() == vector["canonical_jcs"]
    signature, algorithm = sign_request_acceptance_jcs(
        seed=bytes.fromhex(str(vector["seed_hex"])), **kwargs
    )
    assert algorithm == "EdDSA"
    assert signature == vector["signature_hex"]
    assert verify_request_acceptance_jcs(
        pubkey_b64=str(vector["pubkey_b64"]),
        signature_hex=str(vector["signature_hex"]),
        **kwargs,
    )


def test_request_acceptance_order_is_signed() -> None:
    vector = _VECTORS[0]
    assert not verify_request_acceptance_jcs(
        pubkey_b64=str(vector["pubkey_b64"]),
        signature_hex=str(vector["signature_hex"]),
        **request_input({**vector, "items": list(reversed(vector["items"]))}),
    )


# The request acceptance names the requester under the same rule as the offer
# acceptance. The oracle records one payload per requester field left empty, with the
# bytes and raw signature a signer without the check would produce; the canonicalizer and
# the signer raise, and the verifier answers False although that signature verifies.
_REFUSED = _DOC["refused"]


def test_refused_request_acceptance_vectors_cover_each_requester_field() -> None:
    assert sorted(str(v["empty"]) for v in _REFUSED) == ["requester_domain", "requester_id"]


@pytest.mark.parametrize("vector", _REFUSED, ids=[v["name"] for v in _REFUSED])
def test_request_acceptance_naming_an_empty_requester_is_refused(
    vector: dict[str, object], refused: RefusedMatcher
) -> None:
    assert vector[str(vector["empty"])] == ""
    kwargs = request_input(vector)
    with refused(row_refusal(vector), error=ValueError):
        jcs_request_acceptance_payload(**kwargs)
    with refused(row_refusal(vector), error=ValueError):
        sign_request_acceptance_jcs(seed=bytes.fromhex(str(vector["seed_hex"])), **kwargs)
    assert not verify_request_acceptance_jcs(
        pubkey_b64=str(vector["pubkey_b64"]),
        signature_hex=str(vector["signature_hex"]),
        **kwargs,
    )
