"""The FORA client's broker face, outbound validation, fetch and rate limit (Python side) —
mirror of sdk/ts/tests/client.test.ts.

Driven against a peer on the peer network, through the client the SDK builds: what is under
test is the protocol behaviour — the path, the envelope, the routing, the verification and the
failure taxonomy — not httpx.

BOTH faces run every case. The async client is the core and the sync module is a facade
over a blocking httpx client, and the whole point of that arrangement is that they cannot
disagree; parametrizing the suite over the two is what holds it.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clients import ClientFactory, client_config
from harness.origin import caused_by
from harness.verbs import verb_answer

from fora_sdk.client import CallError, _call, _planning, _verbs
from fora_sdk.client.errors import CallErrorKind
from fora_sdk.pop import AGENT_KEY_HEADER
from fora_sdk.wire import ProtocolVersion

if TYPE_CHECKING:
    from harness.agent import Agent
    from harness.faces import Face
    from harness.peers import Peer
    from harness.refusals import RefusedMatcher

# ---------------------------------------------------------------------------
# the broker face, outbound validation, fetch
# ---------------------------------------------------------------------------


def test_the_broker_refuses_locally_with_no_requester(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    broker = client(peer, role="broker", requester=None)
    with pytest.raises(CallError) as info:
        face.run(broker.resolve({}))
    err = info.value
    assert err.kind is CallErrorKind.MALFORMED


def test_a_whole_call_absence_reason_is_an_answer_not_a_failure(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(
        Answer.json(
            {"ver": ProtocolVersion, "absence_reason": "OFFER_ABSENCE_REASON_NOT_IN_CATALOG"}
        )
    )
    broker = client(peer, role="broker")

    result = face.run(broker.resolve({"uris": ["https://site.test/a"]}))

    assert peer.only().path == "/fora.v1.BrokerService/Resolve"
    assert result.absence_reason == "OFFER_ABSENCE_REASON_NOT_IN_CATALOG"
    assert result.groups == []
    # A DiscoveryResponse names no single Exchange; each offer carries its own.
    assert result.exchange == ""


def test_a_request_the_server_could_only_reject_is_refused_before_it_is_sent(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(Answer.json(verb_answer()))

    # ResourceQuery.exchange is required: the contract makes every addressed request name
    # its recipient, so a query without one has exactly one possible answer.
    with pytest.raises(CallError) as info:
        face.run(client(peer).discover({}))
    assert info.value.kind is CallErrorKind.MALFORMED
    assert peer.requests == []


def test_fetch_refuses_without_the_key_the_url_is_bound_to(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    # The delivery URL is bound to the thumbprint of the request-signing key, so the
    # signer IS the key a bound fetch proves possession of.
    peer.answer(Answer.json({}))
    with pytest.raises(CallError) as info:
        face.run(client(peer, signer=None).fetch(peer.url_for("/doc")))
    err = info.value
    assert err.kind is CallErrorKind.NOT_SIGNABLE


def test_fetch_whose_custody_declines_the_proof_is_not_signable(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    # NOT_SIGNABLE, carrying the custody's own error, and the peer sees no connection.
    peer.answer(Answer.json({}))
    with pytest.raises(CallError) as info:
        face.run(client(peer, signer=agent.declining_signer()).fetch(peer.url_for("/doc")))
    assert info.value.kind is CallErrorKind.NOT_SIGNABLE
    assert caused_by(info.value, RuntimeError) is not None
    assert peer.requests == []
    assert peer.connections == 0


def test_fetch_presents_the_proof_and_returns_the_bytes(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(Answer.bytes(b"the bytes", 200, {"content-type": "text/plain; charset=utf-8"}))
    sdk = client(peer)
    url = peer.url_for("/x?sig=abc")

    content = face.run(sdk.fetch(url))

    (request,) = peer.requests
    assert request.header(AGENT_KEY_HEADER)
    assert (request.header("signature-input") or "").startswith("sig1=")

    assert content.body == b"the bytes"
    # The charset belongs to whoever decodes the bytes; the content carries the media type.
    assert content.mime_type == "text/plain"
    assert content.url == url


def test_an_edge_refusal_carries_its_typed_reason(
    face: Face, peer: Peer, client: ClientFactory, refused: RefusedMatcher
) -> None:
    peer.answer(Answer.json({"error": "denied", "reason": "expired"}, status=403))
    with refused("expired") as info:
        face.run(client(peer).fetch(peer.url_for("/doc")))
    err = info.value

    assert err.kind is CallErrorKind.REFUSED
    assert err.detail is not None and err.detail.retrieval_auth_failure is not None
    assert (
        err.detail.retrieval_auth_failure.reason.value
        == "RETRIEVAL_AUTH_FAILURE_REASON_URL_EXPIRED"
    )


def test_an_untokenlike_edge_reason_falls_back_to_the_failure_class(
    face: Face, peer: Peer, client: ClientFactory, refused: RefusedMatcher
) -> None:
    """The refusal body is written by the host just fetched from, so a value that is not
    token-shaped must not render as though the SDK had said it."""

    refusal = {"reason": "Access denied by our WAF. Contact support."}
    peer.answer(Answer.json(refusal, status=403))
    with refused("refused") as info:
        face.run(client(peer).fetch(peer.url_for("/doc")))
    err = info.value

    assert err.detail is None


# The protocol carries ONE agent identity: agent_identity_hash is the thumbprint of the
# request-signing key and the delivery URL is bound to it, so a proof minted under any
# other key presents an identity the URL was not issued to and the edge refuses it. This
# asserts the key the client actually proves possession of.
#
# Mirrors sdk/ts/tests/client.test.ts "proves possession of the SIGNER's key".
def test_fetch_proves_possession_of_the_signers_key_not_a_second_one(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    expected = agent.keys.x

    peer.answer(Answer.bytes(b"body", headers={"content-type": "text/plain"}))
    sdk = client(peer)
    face.run(sdk.fetch(peer.url_for("/x")))

    presented = peer.requests[0].header(AGENT_KEY_HEADER)
    assert presented, "no proof header reached the edge"
    assert presented == expected, (
        "the delivery proof was minted under a key other than the request signer's"
    )


def _rate_limit_of(agent: Agent, rate_limit: dict[str, Any]) -> dict[str, Any]:
    """The rate_limit finish_discover hands back for a discover answer carrying ``rate_limit``."""

    plan = _planning.Plan(
        op="discover", url="u", body=b"", headers={}, timeout=1.0, max_bytes=1 << 20, sent={}
    )
    body = json.dumps({**verb_answer(), "rate_limit": rate_limit})
    result = _verbs.finish_discover(
        client_config(agent, "https://exchange.fora.test"), plan, _call.Answer(200, body)
    )
    assert result.rate_limit is not None
    return dict(result.rate_limit)


# reset_at is handed back as the peer spelled it, because it is the one member the parse
# cannot return unchanged: Pydantic reads it into a datetime and re-renders it, and that
# round trip is not the identity — ".123Z" comes back ".123000Z", nanosecond precision is
# truncated, "+00:00" becomes "Z". TypeScript validates it as a plain string and hands back
# what it was given, so the peer's own spelling is what the two agree on.
@pytest.mark.parametrize(
    "reset_at",
    [
        "2099-01-01T00:00:00Z",
        "2099-01-01T00:00:00.123Z",
        "2099-01-01T00:00:00.123456789Z",
        "2099-01-01T00:00:00+00:00",
    ],
)
def test_a_rate_limit_is_handed_back_as_the_peer_sent_it(reset_at: str, agent: Agent) -> None:
    assert _rate_limit_of(agent, {"reset_at": reset_at, "remaining": 5})["reset_at"] == reset_at


# Every OTHER member comes from the parse, which is what the other two SDKs answer with —
# Go hands back the decoded message and TypeScript's schema coerces and strips the same two
# ways. Answering from the wire made Python the odd one of the three: it said "300" where
# they said 300, and kept a vendor key they both dropped.
def test_a_rate_limits_other_members_are_the_decoded_ones(agent: Agent) -> None:
    # proto3 JSON lets an int32 travel as a string, so this needs no hostile peer.
    rate_limit = _rate_limit_of(agent, {"limit": "300", "remaining": 299, "vendor_extra": "x"})
    assert rate_limit["limit"] == 300, "a string-spelled int32 reached the caller"
    assert rate_limit["remaining"] == 299
    assert "vendor_extra" not in rate_limit, "an undeclared member reached the caller"
