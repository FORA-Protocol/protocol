"""Raw mode: a per-call ``RawBody`` sent exactly as given.

A harness probing how a service refuses a malformed message needs to put bytes on the
wire the SDK would never build — a missing ``ver``, a wrong type, an unknown member —
and still have them signed and the answer decoded. ``RawBody`` is that seam: it replaces
the request of any verb, the SDK fills in nothing and refuses nothing about the message,
and everything around the message (signing, ``before_sign``, the read cap, the decode)
works as for any call.

Every case runs the real client, on both faces, against a peer that verifies the RFC 9421
signature with the SDK's own server-side verifier, so "sent unchanged" also means "signed
over exactly those bytes".
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clients import FixedEndpoint
from harness.exchange import EXCHANGE_HOST
from harness.verbs import verb_answer
from wire.models import TransactionResponse

from fora_sdk.client import CallError, CallErrorKind, RawBody
from fora_sdk.httpsig import content_digest
from fora_sdk.wire import ProtocolVersion

if TYPE_CHECKING:
    import httpx
    from harness.agent import Agent
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer


#: Bytes the SDK would never send: no ver, a field of the wrong type, an unknown member,
#: and whitespace the SDK's own serializer never writes.
_MALFORMED = f'{{ "exchange": "{EXCHANGE_HOST}", "uris": "not-a-list", "surprise": true }}'.encode()


def _answering_sdk(peer: Peer, client: ClientFactory, agent: Agent, role: str) -> Any:
    """A client for ``role`` against a peer that verifies the agent and answers a verb."""
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(verb_answer()))
    return client(peer, role)


def test_raw_bytes_are_sent_and_signed_unchanged(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(verb_answer()))
    sdk = client(peer)

    face.run(sdk.discover(RawBody(_MALFORMED)))

    got = peer.only()
    assert got.body == _MALFORMED
    # Signed over exactly those bytes: the digest is of the raw body, and the peer's
    # verifier accepted the signature that covers it.
    assert got.verdict is not None and got.verdict.valid
    assert got.header("content-digest") == content_digest(_MALFORMED)


def test_a_json_value_is_serialized_once_and_nothing_is_filled_in(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(verb_answer()))
    # A requester is configured, and still not stamped: raw mode fills in nothing.
    sdk = client(peer)

    face.run(sdk.discover(RawBody({"exchange": EXCHANGE_HOST})))

    assert peer.only().body == f'{{"exchange":"{EXCHANGE_HOST}"}}'.encode()


def test_a_string_is_sent_as_its_utf8_bytes(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    sdk = _answering_sdk(peer, client, agent, "catalog")

    text = f'{{"exchange":"{EXCHANGE_HOST}","note":"é"}}'

    face.run(sdk.push_resources(RawBody(text)))

    assert peer.only().body == text.encode()


def test_local_refusals_about_the_message_are_skipped(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    # A catalog push naming no recipient is refused locally as not sent — unless raw.
    sdk = _answering_sdk(peer, client, agent, "catalog")
    body = b'{"entries":[]}'

    face.run(sdk.push_resources(RawBody(body)))

    assert peer.only().body == body
    with pytest.raises(CallError) as caught:
        face.run(client(peer, "catalog").push_resources({"entries": []}))
    assert caught.value.kind is CallErrorKind.NOT_SENT


def test_execute_takes_a_raw_purchase_and_decodes_the_answer(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    answer = {"ver": ProtocolVersion, "items": [{"offer_id": "o-1", "transaction_id": "tx-1"}]}
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json(answer))
    sdk = client(peer)
    body = b'{"items":[]}'

    result = face.run(sdk.execute(RawBody(body)))

    assert peer.only().body == body
    assert peer.only().path == "/fora.v1.ExchangeService/ExecuteTransaction"
    assert isinstance(result, TransactionResponse)
    assert result.items
    assert result.items[0].transaction_id == "tx-1"


def test_the_broker_purchase_takes_a_raw_body(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    sdk = _answering_sdk(peer, client, agent, "broker")

    face.run(sdk.execute(RawBody(b"{}")))

    assert peer.only().path == "/fora.v1.BrokerService/ExecuteTransaction"
    assert peer.only().body == b"{}"


def test_a_routed_verb_still_reads_its_destination_from_the_body(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json({"ver": ProtocolVersion, "report_id": "r-1"}))
    resolver = FixedEndpoint(peer.url)
    sdk = client(peer, endpoint_resolver=resolver)
    body = f'{{"exchange":"{peer.host}","transaction_id":7}}'.encode()

    face.run(sdk.report_usage(RawBody(body)))

    assert resolver.asked == [peer.host]
    got = peer.only()
    assert got.url == f"{peer.url}/fora.v1.ExchangeService/ReportUsage"
    assert got.body == body


@pytest.mark.parametrize("body", [b"{}", b"not json", b'{"exchange": 5}'])
def test_a_routed_raw_body_with_no_usable_exchange_is_not_sent(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent, body: bytes
) -> None:
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json({}))
    resolver = FixedEndpoint(peer.url)
    sdk = client(peer, endpoint_resolver=resolver)

    with pytest.raises(CallError) as caught:
        face.run(sdk.dispute(RawBody(body)))

    assert caught.value.kind is CallErrorKind.NOT_SENT
    assert resolver.asked == []
    assert peer.requests == []


def test_before_sign_still_runs_on_a_raw_body(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    peer.verify_with(agent.resolver())
    peer.answer(
        Answer.json({"ver": ProtocolVersion, "rate": {"tenant_id": "tenant-1", "fee_rate_bps": 0}})
    )
    seen: list[bytes] = []

    def hook(request: httpx.Request) -> httpx.Request:
        seen.append(request.read())
        return request

    sdk = client(peer, "admin", before_sign=hook)
    face.run(sdk.set_tenant_fee_rate(RawBody(b'{"rate":{}}')))

    assert seen == [b'{"rate":{}}']
    assert peer.only().body == b'{"rate":{}}'


def test_the_answer_to_a_raw_call_is_decoded_as_usual(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    # A refusal comes back typed; a malformed success answer is refused as malformed.
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json({"code": "invalid_argument", "message": "bad"}, 400))
    sdk = client(peer)
    with pytest.raises(CallError) as refused:
        face.run(sdk.discover(RawBody(b"{}")))
    assert refused.value.kind is CallErrorKind.REFUSED
    assert refused.value.code == "invalid_argument"

    peer.answer(Answer.json({"ver": ProtocolVersion, "rateLimit": {}}))
    with pytest.raises(CallError) as camel:
        face.run(sdk.discover(RawBody(b"{}")))
    assert camel.value.kind is CallErrorKind.MALFORMED
