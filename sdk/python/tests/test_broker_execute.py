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
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from harness.client import (
    AGENT_KEYID,
    AGENT_PUBLIC,
    AGENT_SEED,
    FACE_IDS,
    FACES,
    REQUESTER,
    Face,
    agent_config,
    signed_offer,
    verified_offer,
)
from harness.signed_peer import SignedPeer, envelope_response

from fora_sdk.client.errors import CallError, CallErrorKind
from fora_sdk.core import (
    Mode,
    StaticOfferKeyResolver,
    Verifier,
    verify_offer_acceptance_jcs,
    verify_request_acceptance_jcs,
)
from fora_sdk.signing_transport import SigningTransport

if TYPE_CHECKING:
    from fora_sdk.client import ClientConfig

_NOW = 1_700_000_000


def _signer(directory: str) -> SigningTransport:
    return SigningTransport(signer_seed=AGENT_SEED, keyid=AGENT_KEYID, signature_agent=directory)


def _broker_config(**overrides: Any) -> ClientConfig:
    return agent_config(**{"base_url": "https://broker.test", **overrides})


def _answer(payload: dict[str, Any]) -> Any:
    return lambda _request: httpx.Response(200, json=payload)


_MIXED_ANSWER: dict[str, Any] = {
    "ver": "1.0",
    "items": [
        {
            "offer_id": "a1",
            "transaction_id": "tx-a1",
            "cost": {"amount": "1.25", "currency": "USD"},
        },
        {
            "offer_id": "b1",
            "refusal": {
                "party": "exchange-b.test",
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
        {"exchange": "exchange-a.test", "offer_ids": ["a1", "a2"], "agent_identity_hash": "h"},
        {"exchange": "exchange-b.test", "offer_ids": ["b1"]},
    ],
    "totals": [{"amount": "1.25", "currency": "USD"}, {"amount": "1.25", "currency": "EUR"}],
}


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_a_mixed_batch_is_one_signed_request_and_the_combined_answer_decodes(face: Face) -> None:
    offers = [
        verified_offer(*signed_offer("exchange-a.test", "a1")),
        verified_offer(*signed_offer("exchange-b.test", "b1")),
        verified_offer(*signed_offer("exchange-a.test", "a2")),
    ]
    peer = SignedPeer.for_agent(_answer(_MIXED_ANSWER))

    resp = face.run(face.broker(_broker_config(), peer).execute(offers, idempotency_key="k-1"))

    received = peer.only()
    assert received.verdict.valid
    assert (
        str(received.request.url) == "https://broker.test/fora.v1.BrokerService/ExecuteTransaction"
    )
    body = json.loads(received.request.content)
    assert body["ver"] == "1.0"
    assert body["idempotency_key"] == "k-1"
    assert body["requester"] == REQUESTER
    assert [item["offer"]["offer_id"] for item in body["items"]] == ["a1", "b1", "a2"]
    pub = base64.b64encode(AGENT_PUBLIC).decode()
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
    assert refusal.party == "exchange-b.test"
    assert refusal.detail.transaction_denial.reason.value == "DENIAL_REASON_ACCOUNT_NOT_REGISTERED"
    assert items[2].transaction_id == "tx-a2"
    # Per-currency totals stay apart: never summed across currencies.
    assert [(c.currency, c.amount) for c in resp.totals] == [("USD", "1.25"), ("EUR", "1.25")]
    assert [o.exchange for o in resp.exchanges] == ["exchange-a.test", "exchange-b.test"]


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_a_single_offer_is_the_one_item_purchase(face: Face) -> None:
    peer = SignedPeer.for_agent(_answer({"ver": "1.0"}))

    face.run(
        face.broker(_broker_config(), peer).execute(
            [verified_offer(*signed_offer("exchange-a.test", "a1"))]
        )
    )

    body = json.loads(peer.only().request.content)
    assert len(body["items"]) == 1
    assert body["idempotency_key"]
    assert "agent_request_acceptance" in body


def _unaddressed() -> Any:
    offer = {"offer_id": "x", "expires_at": "2099-01-01T00:00:00Z", "signature": "ab"}
    off = Verifier(mode=Mode.OFF, resolver=StaticOfferKeyResolver({}), now=lambda: _NOW)
    return off.sort([offer]).verified[0]


_LOCAL_REFUSALS: list[tuple[str, dict[str, Any], str, CallErrorKind]] = [
    (
        "requester domain is not the signing directory",
        {"requester": {**REQUESTER, "domain": "someone-else.test"}},
        "offers",
        CallErrorKind.MALFORMED,
    ),
    (
        "no signature agent",
        {"signer": SigningTransport(signer_seed=AGENT_SEED, keyid=AGENT_KEYID)},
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
        "offers": [verified_offer(*signed_offer("exchange-a.test", "a1"))],
        "none": [],
        "unaddressed": [_unaddressed()],
    }[which]
    peer = SignedPeer.for_agent()

    with pytest.raises(CallError) as caught:
        face.run(face.broker(_broker_config(**overrides), peer).execute(offers))

    assert caught.value.kind is kind
    assert peer.seen == [], "the Broker was contacted; this refusal must be local"


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_an_explicit_443_and_case_in_the_requester_name_the_same_directory(face: Face) -> None:
    # The requester check is the recipient-identity rule: case-folded, and an explicit
    # :443 the same as no port.
    peer = SignedPeer.for_agent(_answer({"ver": "1.0"}))
    config = _broker_config(requester={**REQUESTER, "domain": "AGENT.test:443"})

    face.run(
        face.broker(config, peer).execute([verified_offer(*signed_offer("exchange-a.test", "a1"))])
    )

    assert peer.only().verdict.valid


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize(
    "directory",
    ["https://AGENT.test", "https://agent.test:443", "https://agent.test/.well-known/x"],
    ids=["uppercase", "default_port", "path"],
)
def test_a_directory_that_is_not_an_origin_is_refused_locally(face: Face, directory: str) -> None:
    # A Signature-Agent member is the ASCII serialization of an https origin, so the
    # signer refuses any other spelling and the call is malformed before it is sent.
    peer = SignedPeer.for_agent(_answer({"ver": "1.0"}))
    config = _broker_config(signer=_signer(directory))

    with pytest.raises(CallError) as caught:
        face.run(
            face.broker(config, peer).execute(
                [verified_offer(*signed_offer("exchange-a.test", "a1"))]
            )
        )

    assert caught.value.kind is CallErrorKind.MALFORMED
    assert peer.seen == [], "the Broker was contacted; this refusal must be local"


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_the_brokers_own_refusal_is_a_call_error_with_its_typed_reason(face: Face) -> None:
    refused = envelope_response(
        401,
        {
            "code": "unauthenticated",
            "message": "requester mismatch",
            "details": [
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
        },
    )
    peer = SignedPeer.for_agent(lambda _request: refused)

    with pytest.raises(CallError) as caught:
        face.run(
            face.broker(_broker_config(), peer).execute(
                [verified_offer(*signed_offer("exchange-a.test", "a1"))]
            )
        )

    detail = caught.value.detail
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
    peer = SignedPeer.for_agent(_answer({"ver": "1.0"}))
    offers = [
        verified_offer(*signed_offer("exchange.test", "o1")),
        verified_offer(*signed_offer("exchange.test", "o2")),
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
        verified_offer(*signed_offer("exchange.test", "o1")),
        verified_offer(*signed_offer("exchange-b.test", "o2")),
    ]

    with pytest.raises(CallError) as caught:
        face.run(face.client(agent_config(), peer).execute(offers))

    assert caught.value.kind is CallErrorKind.MALFORMED
    assert "BrokerClient.execute" in str(caught.value)
    assert peer.seen == []
