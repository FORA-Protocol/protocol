"""BrokerClient.execute and the batch form of Client.execute, through the public faces.

The peer is a ``peer`` with ``verify_with``: it runs the SDK's own server-side verifier on
every request and refuses one that does not verify, so a passing test proves a Broker
would have authenticated the call, not only that bytes were sent. Behind the verifier it
answers the combined response a relaying Broker hands back. What the client owns —
building and signing the request, the local refusals, decoding the answer — is what these
tests assert. Mirrors sdk/go/connect/broker_execute_test.go.
"""

from __future__ import annotations

import base64
import traceback
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.exchange import (
    EXCHANGE_A,
    EXCHANGE_B,
    EXCHANGE_HOST,
    issue,
    signed_offer,
    verified_offer,
)
from harness.peers import unauthenticated
from harness.verbs import verb_answer

from fora_sdk import RefusalError
from fora_sdk.client import CallError
from fora_sdk.client.errors import CallErrorKind
from fora_sdk.core import (
    verify_offer_acceptance_jcs,
    verify_request_acceptance_jcs,
)
from fora_sdk.wire import ProtocolVersion

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.agent import Agent
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

_BROKER_PATH = "/fora.v1.BrokerService/ExecuteTransaction"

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
    # The keys are written out, not derived again here, so a seeding that gives both
    # Exchanges one key, or any other, fails this test.
    public_a = issue("exchange-a", "a1").public_key
    public_b = issue("exchange-b", "b1").public_key
    assert public_a.hex() == "fe97176a79de0dccf7aee85a19010fc7eac9eca7dbbe3266aeca9a201061a755"
    assert public_b.hex() == "1716cbe72f072569e182281d38fc0638cfeee763aa941632e78723c3d9457be3"


def test_a_mixed_batch_is_one_signed_request_and_the_combined_answer_decodes(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    offers = [
        issue("exchange-a", "a1").verified,
        issue("exchange-b", "b1").verified,
        issue("exchange-a", "a2").verified,
    ]
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(_MIXED_ANSWER))

    resp = face.run(client(peer, role="broker").execute(offers, idempotency_key="k-1"))

    received = peer.only()
    assert received.verdict is not None
    assert received.verdict.valid
    assert received.path == _BROKER_PATH
    body = received.json()
    assert body["ver"] == "1.0"
    assert body["idempotency_key"] == "k-1"
    assert body["requester"] == agent.requester
    assert [item["offer"]["offer_id"] for item in body["items"]] == ["a1", "b1", "a2"]
    pub = base64.b64encode(agent.keys.public).decode()
    for item in body["items"]:
        assert verify_offer_acceptance_jcs(
            pubkey_b64=pub,
            signature_hex=item["agent_acceptance"]["signature"],
            offer_sig=item["offer"]["signature"],
            requester_id=agent.requester["id"],
            requester_domain=agent.requester["domain"],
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
        requester_id=agent.requester["id"],
        requester_domain=agent.requester["domain"],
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


def test_a_single_offer_is_the_one_item_purchase(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(verb_answer()))

    face.run(client(peer, role="broker").execute([verified_offer(*signed_offer(EXCHANGE_A, "a1"))]))

    body = peer.only().json()
    assert len(body["items"]) == 1
    assert body["idempotency_key"]
    assert "agent_request_acceptance" in body


def test_an_explicit_443_and_case_in_the_requester_name_the_same_directory(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    # The requester check is the recipient-identity rule: case-folded, and an explicit
    # :443 the same as no port.
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(verb_answer()))
    requester = {**agent.requester, "domain": f"{agent.requester['domain'].upper()}:443"}

    face.run(
        client(peer, role="broker", requester=requester).execute(
            [verified_offer(*signed_offer(EXCHANGE_A, "a1"))]
        )
    )

    verdict = peer.only().verdict
    assert verdict is not None
    assert verdict.valid


@pytest.mark.parametrize(
    "spelled",
    [
        lambda directory: directory.replace("agent", "AGENT"),
        lambda directory: f"{directory}:443",
        lambda directory: f"{directory}/.well-known/x",
    ],
    ids=["uppercase", "default_port", "path"],
)
def test_a_directory_that_is_not_an_origin_is_refused_locally(
    face: Face,
    peer: Peer,
    client: ClientFactory,
    agent: Agent,
    spelled: Callable[[str], str],
) -> None:
    # A Signature-Agent member is the ASCII serialization of an https origin, so the
    # signer refuses any other spelling and the call is malformed before it is sent.
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(verb_answer()))
    signer = agent.signer(spelled(agent.directory_url))

    with pytest.raises(CallError) as caught:
        face.run(
            client(peer, role="broker", signer=signer).execute(
                [verified_offer(*signed_offer(EXCHANGE_A, "a1"))]
            )
        )

    assert caught.value.kind is CallErrorKind.MALFORMED
    assert peer.requests == [], "the Broker was contacted; this refusal must be local"


@pytest.mark.parametrize("scheme", ["https", "http"])
def test_a_signature_agent_with_credentials_is_refused_without_naming_them(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent, scheme: str
) -> None:
    # The refusal names the value, and a Signature-Agent can carry a credential, so every
    # message in the chain, the reader's included, carries the value with its userinfo
    # redacted.
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(verb_answer()))
    directory = agent.directory_url.replace("https://", f"{scheme}://user:pw@")
    broker = client(peer, role="broker", signer=agent.signer(directory))

    with pytest.raises(CallError) as caught:
        face.run(broker.execute([verified_offer(*signed_offer(EXCHANGE_A, "a1"))]))

    assert isinstance(caught.value.cause, RefusalError)
    assert caught.value.cause.reason == "signature_agent_not_origin"
    chain = "".join(traceback.format_exception(caught.value))
    assert "pw" not in chain, chain
    assert peer.requests == []


def test_the_brokers_own_refusal_is_a_call_error_with_its_typed_reason(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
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
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(refused, 401))

    with pytest.raises(CallError) as caught:
        face.run(
            client(peer, role="broker").execute([verified_offer(*signed_offer(EXCHANGE_A, "a1"))])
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


def _answered_offers(peer: Peer, agent: Agent, second_exchange: str) -> list[Any]:
    """Make the peer verify the agent and answer a verb; return offers ``o1`` from the
    home exchange and ``o2`` from ``second_exchange``."""
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(verb_answer()))
    return [
        verified_offer(*signed_offer(EXCHANGE_HOST, "o1")),
        verified_offer(*signed_offer(second_exchange, "o2")),
    ]


def test_client_execute_buys_several_offers_from_one_exchange(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    offers = _answered_offers(peer, agent, EXCHANGE_HOST)

    face.run(client(peer).execute(offers, idempotency_key="k-2"))

    received = peer.only()
    assert received.url.endswith("/fora.v1.ExchangeService/ExecuteTransaction")
    body = received.json()
    assert [i["offer"]["offer_id"] for i in body["items"]] == ["o1", "o2"]
    assert len(body["agent_request_acceptance"]["payload"]["items"]) == 2


def test_client_execute_refuses_offers_from_several_exchanges(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    offers = _answered_offers(peer, agent, EXCHANGE_B)

    with pytest.raises(CallError) as caught:
        face.run(client(peer).execute(offers))

    assert caught.value.kind is CallErrorKind.MALFORMED
    assert "BrokerClient.execute" in str(caught.value)
    assert peer.requests == []
