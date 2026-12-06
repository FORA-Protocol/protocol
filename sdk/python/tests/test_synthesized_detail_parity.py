"""Synthesized-detail parity (Python side) — replay of the shared Go-oracle corpus.

Mirrors ``sdk/ts/tests/synthesized-detail.parity.test.ts`` and the Go leg
``sdk/go/connect/synthesized_detail_corpus_test.go``.

Decoding a peer's ErrorDetail is already pinned elsewhere. These two details are
different: nothing on the wire says what they should contain, so the domain, the sentence
and the typed reason are AUTHORED — three times, in three languages, from three copies of
one decision. That is the shape that drifts silently, and it had: this port derived each
edge reason's enum name by uppercasing the token, which is right for two of the eleven
tokens the protocol records and wrong for the rest, so nine real edge refusals carried a
typed reason in Go and none here.

Field errors are compared by PATH and never by text. The constraint prose comes from a
different validator library in each language and the contract calls it non-authoritative,
so pinning it here would pin an accident.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clients import FixedRequirements
from harness.corpus import GO_CONNECT_TESTDATA, load_json, outcome_of
from harness.exchange import EXCHANGE_HOST
from harness.replay import assert_recorded_reason

from fora_sdk.client.errors import CallError, CallErrorKind
from fora_sdk.regschema import compile_registration_schema
from fora_sdk.resolvers import RegistrationRequirements

if TYPE_CHECKING:
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

_CORPUS = load_json(GO_CONNECT_TESTDATA / "synthesized-detail-vectors.json")
_PRECHECK = _CORPUS["registration_precheck"]
_EDGE = _CORPUS["edge_refusal"]


def _assert_recorded_detail(err: CallError, vector: dict[str, Any]) -> None:
    """The detail matches what the oracle recorded for this row."""
    detail = err.detail
    assert detail is not None
    assert (detail.domain or "") == vector["domain"]
    assert (detail.message or "") == vector["message"]
    assert_recorded_reason(detail, vector)
    # Nothing this SDK wrote itself is attributed to a peer. Every detail in this corpus
    # is one the SDK authored, so the recorded peer_message is empty on every row; this
    # port once derived the field from whatever detail was at hand, including these.
    assert (err.peer_message or "") == vector["peer_message"]


@pytest.mark.parametrize("vector", _PRECHECK, ids=[v["name"] for v in _PRECHECK])
def test_the_registration_pre_check_detail_matches_the_oracle(
    vector: dict[str, Any], face: Face, peer: Peer, client: ClientFactory
) -> None:
    schema, verdict = compile_registration_schema(vector["schema"].encode())
    assert verdict == "accepted", "the row's own schema does not compile"
    peer.answer(Answer.json({}))
    sdk = client(
        peer,
        role="account",
        registration_requirements=FixedRequirements(
            RegistrationRequirements(schema=schema, verdict=verdict)
        ),
    )

    with pytest.raises(CallError) as caught:
        face.run(sdk.register({"exchange": EXCHANGE_HOST, "registration_data": vector["data"]}))

    err = caught.value
    assert err.kind is CallErrorKind.MALFORMED
    assert outcome_of(False, err.reason_of()) == vector["outcome"]
    _assert_recorded_detail(err, vector)
    assert err.detail is not None
    failure = err.detail.registration_failure
    assert failure is not None
    assert [f.path or "" for f in failure.field_errors or []] == vector["field_error_paths"]
    assert peer.requests == [], "the pre-check refusal reached the wire"


@pytest.mark.parametrize("vector", _EDGE, ids=[v["name"] for v in _EDGE])
def test_the_content_leg_detail_matches_the_oracle(
    vector: dict[str, Any], face: Face, peer: Peer, client: ClientFactory
) -> None:
    token = vector["reason_token"]
    peer.answer(Answer.json({"error": "denied", "reason": token}, 403))

    with pytest.raises(CallError) as caught:
        face.run(client(peer).fetch(peer.url_for("/doc")))
    err = caught.value

    # The raw token reaches the caller either way; only the typed reason is at stake, so a
    # row that records none must still carry the refusal.
    assert err.reason_of() == token
    assert outcome_of(False, err.reason_of()) == vector["outcome"]

    if vector["reason_field"] == "":
        # The protocol records no reason for this token, or records two and so cannot say
        # which check ran. Promoting one would attribute a failure the wire never
        # attributed.
        assert err.detail is None
        return
    _assert_recorded_detail(err, vector)
