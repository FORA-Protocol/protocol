"""BrokerClient.execute and the batch form of Client.execute, through the public faces.

The peer is :class:`harness.signed_peer.SignedPeer`: it runs the SDK's own server-side verifier on
every request and refuses one that does not verify, so a passing test proves a Broker
would have authenticated the call, not only that bytes were sent. Behind the verifier it
answers the combined response a relaying Broker hands back. What the client owns —
building and signing the request, the local refusals, decoding the answer — is what these
tests assert. Mirrors sdk/go/connect/broker_execute_test.go.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from harness.client import (
    AGENT,
    BROKER_URL,
    EXCHANGE_A,
    EXCHANGE_B,
    EXCHANGE_HOST,
    FACE_IDS,
    FACES,
    REQUESTER,
    Face,
    agent_config,
    agent_signer,
    broker_config,
    call_fails,
    exchange_offer_key,
    issued_offer,
    unaddressed_offer,
    verified_offer,
)
from harness.signed_peer import SignedPeer, unauthenticated

from fora_sdk.client.errors import CallErrorKind
from fora_sdk.core import (
    verify_offer_acceptance_jcs,
    verify_request_acceptance_jcs,
)
from fora_sdk.wire import ProtocolVersion

_MIXED_ANSWER: dict[str, Any] = {
    "ver": ProtocolVersion,
    "items": [
        {
            "offer_id": "a1",
            "transaction_id": "tx-a1",
            "cost": {"amount": "1.25", "currency": "USD"},
        },
        {
            "offer_id": "b1",
            "refusal": {
                "party": EXCHANGE_B,
                "code": "permission_denied",
                "detail": {
                    "domain": "fora.v1.ExchangeService",
                    "message": "no account",
                    "transaction_denial": {"reason": "DENIAL_REASON_ACCOUNT_NOT_REGISTERED"},
                },
            },
        },
        {
            "offer_id": "a2",
            "transaction_id": "tx-a2",
            "cost": {"amount": "1.25", "currency": "EUR"},
        },
    ],
    "exchanges": [
        {"exchange": EXCHANGE_A, "offer_ids": ["a1", "a2"], "agent_identity_hash": "h"},
        {"exchange": EXCHANGE_B, "offer_ids": ["b1"]},
    ],
    "totals": [{"amount": "1.25", "currency": "USD"}, {"amount": "1.25", "currency": "EUR"}],
}


def test_the_exchanges_of_a_mixed_batch_sign_with_keys_of_their_own() -> None:
    # The keys are written out, not derived again here, and each Exchange's issued offer
    # must verify under its own written-out key, so a harness that seeds both Exchanges
    # alike, or seeds them any other way, fails this test.
    public_a = bytes.fromhex("530a0f80d0741d7f0141877beca8e071e1afb5b41650e95d00cd4620cc41e088")
    public_b = bytes.fromhex("69f1a2215e09bd1d625ba15cac16213ff1c879844e3bfcab547e775b4a641dbd")
    assert exchange_offer_key(EXCHANGE_A).raw_pub == public_a
    assert exchange_offer_key(EXCHANGE_B).raw_pub == public_b
    verified_offer(issued_offer(EXCHANGE_A, "a1").offer, public_a)
    verified_offer(issued_offer(EXCHANGE_B, "b1").offer, public_b)


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_a_mixed_batch_is_one_signed_request_and_the_combined_answer_decodes(face: Face) -> None:
    offers = [
        issued_offer(EXCHANGE_A, "a1"),
        issued_offer(EXCHANGE_B, "b1"),
        issued_offer(EXCHANGE_A, "a2"),
    ]
    peer = SignedPeer.answering(_MIXED_ANSWER)

    resp = face.run(
        face.build("BrokerClient", broker_config(), peer).execute(offers, idempotency_key="k-1")
    )

    received = peer.only()
    assert received.verdict.valid
    assert str(received.request.url) == f"{BROKER_URL}/fora.v1.BrokerService/ExecuteTransaction"
    body = json.loads(received.request.content)
    assert body["ver"] == "1.0"
    assert body["idempotency_key"] == "k-1"
    assert body["requester"] == REQUESTER
    assert [item["offer"]["offer_id"] for item in body["items"]] == ["a1", "b1", "a2"]
    pub = base64.b64encode(AGENT.key.raw_pub).decode()
    for item in body["items"]:
        assert verify_offer_acceptance_jcs(
            pubkey_b64=pub,
            signature_hex=item["agent_acceptance"]["signature"],
            offer_sig=item["offer"]["signature"],
            requester_id=REQUESTER["id"],
            requester_domain=REQUESTER["domain"],
            idempotency_key="k-1",
        )
    # One request acceptance over the complete ordered set, which every Exchange the Broker
    # relays to checks its own projection against.
    signed_items = [(i["offer"]["signature"], i["offer"]["exchange"]) for i in body["items"]]
    acceptance = body["agent_request_acceptance"]
    assert [(i["offer_sig"], i["exchange"]) for i in acceptance["payload"]["items"]] == signed_items
    assert verify_request_acceptance_jcs(
        pubkey_b64=pub,
        signature_hex=acceptance["signature"],
        items=signed_items,
        requester_id=REQUESTER["id"],
        requester_domain=REQUESTER["domain"],
        idempotency_key="k-1",
    )

    items = resp.items
    assert items[0].transaction_id == "tx-a1"
    assert items[0].refusal is None
    refusal = items[1].refusal
    assert refusal is not None
    assert refusal.code == "permission_denied"
    assert refusal.party == EXCHANGE_B
    assert refusal.detail.transaction_denial.reason.value == "DENIAL_REASON_ACCOUNT_NOT_REGISTERED"
    assert items[2].transaction_id == "tx-a2"
    # Per-currency totals stay apart: never summed across currencies.
    assert [(c.currency, c.amount) for c in resp.totals] == [("USD", "1.25"), ("EUR", "1.25")]
    assert [o.exchange for o in resp.exchanges] == [EXCHANGE_A, EXCHANGE_B]


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_a_single_offer_is_the_one_item_purchase(face: Face) -> None:
    peer = SignedPeer.for_agent()

    face.run(
        face.build("BrokerClient", broker_config(), peer).execute([issued_offer(EXCHANGE_A, "a1")])
    )

    body = json.loads(peer.only().request.content)
    assert len(body["items"]) == 1
    assert body["idempotency_key"]
    assert "agent_request_acceptance" in body


_LOCAL_REFUSALS: list[tuple[str, dict[str, Any], str, CallErrorKind]] = [
    (
        "requester domain is not the signing directory",
        {"requester": {**REQUESTER, "domain": "someone-else.test"}},
        "offers",
        CallErrorKind.MALFORMED,
    ),
    (
        "no signature agent",
        {"signer": agent_signer("")},
        "offers",
        CallErrorKind.MALFORMED,
    ),
    ("no requester", {"requester": None}, "offers", CallErrorKind.MALFORMED),
    # Every acceptance names the requester, so a requester missing either half cannot buy.
    (
        "requester with no id",
        {"requester": {**REQUESTER, "id": ""}},
        "offers",
        CallErrorKind.MALFORMED,
    ),
    (
        "requester with no domain",
        {"requester": {**REQUESTER, "domain": ""}},
        "offers",
        CallErrorKind.MALFORMED,
    ),
    ("no signer", {"signer": None}, "offers", CallErrorKind.NOT_SIGNABLE),
    ("no offers", {}, "none", CallErrorKind.MALFORMED),
    ("offer names no exchange", {"validation": "off"}, "unaddressed", CallErrorKind.MALFORMED),
]


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize(
    ("name", "overrides", "which", "kind"), _LOCAL_REFUSALS, ids=[r[0] for r in _LOCAL_REFUSALS]
)
def test_every_precondition_is_refused_before_sending(
    face: Face, name: str, overrides: dict[str, Any], which: str, kind: CallErrorKind
) -> None:
    del name
    offers = {
        "offers": [issued_offer(EXCHANGE_A, "a1")],
        "none": [],
        "unaddressed": [unaddressed_offer()],
    }[which]
    peer = SignedPeer.for_agent()

    caught = call_fails(
        lambda: face.build("BrokerClient", broker_config(**overrides), peer).execute(offers), face
    )

    assert caught.kind is kind
    assert peer.seen == [], "the Broker was contacted; this refusal must be local"


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_an_explicit_443_and_case_in_the_requester_name_the_same_directory(face: Face) -> None:
    # The requester check is the recipient-identity rule: case-folded, and an explicit
    # :443 the same as no port.
    peer = SignedPeer.for_agent()
    config = broker_config(requester={**REQUESTER, "domain": f"{REQUESTER['domain'].upper()}:443"})

    face.run(face.build("BrokerClient", config, peer).execute([issued_offer(EXCHANGE_A, "a1")]))

    assert peer.only().verdict.valid


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize(
    "directory",
    [
        AGENT.directory.replace("agent", "AGENT"),
        f"{AGENT.directory}:443",
        f"{AGENT.directory}/.well-known/x",
    ],
    ids=["uppercase", "default_port", "path"],
)
def test_a_directory_that_is_not_an_origin_is_refused_locally(face: Face, directory: str) -> None:
    # A Signature-Agent member is the ASCII serialization of an https origin, so the
    # signer refuses any other spelling and the call is malformed before it is sent.
    peer = SignedPeer.for_agent()
    config = broker_config(signer=agent_signer(directory))

    caught = call_fails(
        lambda: face.build("BrokerClient", config, peer).execute([issued_offer(EXCHANGE_A, "a1")]),
        face,
    )

    assert caught.kind is CallErrorKind.MALFORMED
    assert peer.seen == [], "the Broker was contacted; this refusal must be local"


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_the_brokers_own_refusal_is_a_call_error_with_its_typed_reason(face: Face) -> None:
    refused = unauthenticated(
        "requester mismatch",
        details=[
            {
                "type": "fora.v1.ErrorDetail",
                "debug": {
                    "domain": "fora.v1.BrokerService",
                    "requestAuthFailure": {
                        "reason": "REQUEST_AUTH_FAILURE_REASON_SIGNATURE_INVALID"
                    },
                },
            }
        ],
    )
    peer = SignedPeer.answering(refused, 401)

    caught = call_fails(
        lambda: face.build("BrokerClient", broker_config(), peer).execute(
            [issued_offer(EXCHANGE_A, "a1")]
        ),
        face,
    )

    detail = caught.detail
    assert detail is not None
    assert detail.request_auth_failure is not None
    assert (
        detail.request_auth_failure.reason.value == "REQUEST_AUTH_FAILURE_REASON_SIGNATURE_INVALID"
    )


# ---------------------------------------------------------------------------
# Client.execute: the batch form at one Exchange
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_client_execute_buys_several_offers_from_one_exchange(face: Face) -> None:
    peer = SignedPeer.for_agent()
    offers = [
        issued_offer(EXCHANGE_HOST, "o1"),
        issued_offer(EXCHANGE_HOST, "o2"),
    ]

    face.run(face.client(agent_config(), peer).execute(offers, idempotency_key="k-2"))

    received = peer.only()
    assert str(received.request.url).endswith("/fora.v1.ExchangeService/ExecuteTransaction")
    body = json.loads(received.request.content)
    assert [i["offer"]["offer_id"] for i in body["items"]] == ["o1", "o2"]
    assert len(body["agent_request_acceptance"]["payload"]["items"]) == 2


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_client_execute_refuses_offers_from_several_exchanges(face: Face) -> None:
    peer = SignedPeer.for_agent()
    offers = [
        issued_offer(EXCHANGE_HOST, "o1"),
        issued_offer(EXCHANGE_B, "o2"),
    ]

    caught = call_fails(lambda: face.client(agent_config(), peer).execute(offers), face)

    assert caught.kind is CallErrorKind.MALFORMED
    assert "BrokerClient.execute" in str(caught)
    assert peer.seen == []
