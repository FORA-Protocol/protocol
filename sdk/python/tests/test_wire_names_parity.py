"""Wire-name and hex parity (Python side) — replay of the shared Go-oracle corpus.

Mirrors sdk/ts/tests/wire-names.parity.test.ts and the Go leg
sdk/go/helpers/wire_names_corpus_test.go.

Two textual rules every SDK applies to bytes a PEER chose, and that had drifted into one
transcription per language.

``snake_from_json_name`` inverts protojson's lowerCamelCase spelling. Three copies existed
and they did not agree: two tested an ASCII-uppercase predicate and one tested "not equal
to its own lowercase", which answer differently for a titlecase character. The rule is
ASCII ``A-Z`` and nothing else, which is exactly what protojson can produce.

Hex is how ``Offer.signature`` and the acceptance signature arrive. Go and Python refuse a
sign, whitespace and an odd length; JavaScript's ``parseInt`` accepted all three, so one
language read a signature where two read garbage.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import ACCEPTED, GO_TESTDATA, load_json, outcome_of
from harness.exchange import EXCHANGE_HOST, offer_verifier

from fora_sdk._wire_names import snake_from_json_name
from fora_sdk.core import sign_offer_acceptance_jcs, verify_offer_acceptance_jcs

if TYPE_CHECKING:
    from harness.agent import Agent

_DOC = load_json(GO_TESTDATA / "wire-names-vectors.json")
_SNAKE: list[dict[str, Any]] = _DOC["snake_from_json_name"]
_HEX: list[dict[str, Any]] = _DOC["hex_decode"]

#: What a rejected offer reports when the decode of its signature refused the value.
_HEX_REFUSAL = "bad_signature_hex"


def test_the_vector_sets_assert_both_outcomes() -> None:
    assert _SNAKE and _HEX
    assert any(v["outcome"] != ACCEPTED for v in _HEX), "no refused hex vector"
    assert any(v["outcome"] == ACCEPTED for v in _HEX), "no accepted hex vector"


@pytest.mark.parametrize("vector", _SNAKE, ids=[v["name"] for v in _SNAKE])
def test_snake_from_json_name(vector: dict[str, Any]) -> None:
    assert snake_from_json_name(vector["json_name"]) == vector["snake"]
    assert vector["outcome"] == ACCEPTED


@pytest.mark.parametrize("vector", _HEX, ids=[v["name"] for v in _HEX])
def test_hex_decode(vector: dict[str, Any]) -> None:
    """Driven through the Verifier, whose REJECTION TOKEN separates the two outcomes.

    ``bad_signature_hex`` means the decode refused the value; any other token
    (``offer_signature_invalid``) means it decoded and did not match, which is the row's
    ``accepted``. The corpus is asserted through a public face and nothing new is exported.

    Asserting only that verification failed would assert nothing: it fails for every vector
    either way, which is how the TypeScript half of this replay stayed green while its
    decoder was lenient.
    """
    result = offer_verifier(bytes(32)).sort(
        [
            {
                "exchange": EXCHANGE_HOST,
                "signature": vector["hex"],
                "expires_at": "2099-01-01T00:00:00Z",
            }
        ]
    )
    assert not result.verified
    rejection = result.rejected[0]
    decoded = rejection.token != _HEX_REFUSAL
    assert outcome_of(decoded, rejection.token) == vector["outcome"], (
        f"{vector['name']}: {rejection.reason}"
    )


def test_a_value_only_a_lenient_decoder_would_accept_does_not_verify(agent: Agent) -> None:
    """The ACCEPTANCE decoder is a second copy of the rule, on a face answering a boolean.

    A refused decode and a signature that merely does not match both read ``False``, so no
    corpus vector fed to it can separate them — which is how this half stayed ungated while
    the offer half was pinned.

    What separates them is a value a LENIENT decoder reads as the RIGHT bytes.
    ``bytes.fromhex`` skips ASCII whitespace between bytes, so a genuine signature with one
    space inserted decodes to the identical bytes there and is refused by the strict check.
    That is the mutation this test exists to fail.
    """

    public = base64.b64encode(agent.keys.public).decode()
    fields = {
        "offer_sig": "abcd",
        "requester_id": agent.requester["id"],
        "requester_domain": agent.requester["domain"],
        "idempotency_key": "idem-1",
    }
    genuine, _algorithm = sign_offer_acceptance_jcs(seed=agent.keys.seed, **fields)

    # The control: it verifies as issued.
    assert verify_offer_acceptance_jcs(**fields, signature_hex=genuine, pubkey_b64=public)

    # A space between two pairs. bytes.fromhex rebuilds the exact signature from this.
    lenient_only = f"{genuine[:4]} {genuine[4:]}"
    assert lenient_only != genuine
    assert not verify_offer_acceptance_jcs(
        **fields, signature_hex=lenient_only, pubkey_b64=public
    ), "a signature carrying embedded whitespace was accepted"
