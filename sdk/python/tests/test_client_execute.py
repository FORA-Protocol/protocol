"""The FORA client's execute and the offer-derived routing (Python side) — mirror of
sdk/ts/tests/client.test.ts.

Driven against a peer on the peer network, through the client the SDK builds: what is under
test is the protocol behaviour — the path, the envelope, the routing, the verification and the
failure taxonomy — not httpx.

BOTH faces run every case. The async client is the core and the sync module is a facade
over a blocking httpx client, and the whole point of that arrangement is that they cannot
disagree; parametrizing the suite over the two is what holds it.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

import httpx
import pytest
from harness.answers import Answer
from harness.clients import ClientFactory, FixedEndpoint
from harness.exchange import (
    EXCHANGE_HOST,
    signed_offer,
    unaddressed_offer,
    verified_offer,
)

from fora_sdk import refusal_reason
from fora_sdk.client import CallError
from fora_sdk.client.errors import CallErrorKind
from fora_sdk.core import verify_offer_acceptance_jcs, verify_request_acceptance_jcs
from fora_sdk.resolvers.errors import ManifestVersionRefusedError, NoEndpointError
from fora_sdk.wire import ProtocolVersion

if TYPE_CHECKING:
    from harness.agent import Agent
    from harness.faces import Face
    from harness.peers import Peer, PeerFactory

# ---------------------------------------------------------------------------
# execute
# ---------------------------------------------------------------------------


def test_execute_sends_the_reflected_offer_and_a_verifying_acceptance(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:

    offer, public = signed_offer()
    peer.answer(Answer.json({"ver": ProtocolVersion}))
    sdk = client(peer)

    face.run(sdk.execute(verified_offer(offer, public), idempotency_key="idem-1"))

    body = peer.only().json()
    assert peer.requests[0].path == "/fora.v1.ExchangeService/ExecuteTransaction"
    assert body["idempotency_key"] == "idem-1"
    item = body["items"][0]
    assert item["offer"] == offer
    # An Exchange checks this, so a request without a verifying acceptance can only ever
    # be refused — asserting it is what makes the verb useful rather than merely sent.
    assert verify_offer_acceptance_jcs(
        pubkey_b64=base64.b64encode(agent.keys.public).decode(),
        signature_hex=item["agent_acceptance"]["signature"],
        offer_sig=offer["signature"],
        requester_id=agent.requester["id"],
        requester_domain=agent.requester["domain"],
        idempotency_key="idem-1",
    )
    # The request-level acceptance travels beside the per-item one. The wire
    # payload must spell exactly what was signed, and the signature must verify
    # the way a receiving Exchange would check it.

    request_acceptance = body["agent_request_acceptance"]
    assert request_acceptance["payload"] == {
        "items": [{"offer_sig": offer["signature"], "exchange": EXCHANGE_HOST}],
        "requester_id": agent.requester["id"],
        "requester_domain": agent.requester["domain"],
        "idempotency_key": "idem-1",
    }
    assert request_acceptance["signature_algorithm"] == "EdDSA"
    assert verify_request_acceptance_jcs(
        pubkey_b64=base64.b64encode(agent.keys.public).decode(),
        signature_hex=request_acceptance["signature"],
        items=[(offer["signature"], EXCHANGE_HOST)],
        requester_id=agent.requester["id"],
        requester_domain=agent.requester["domain"],
        idempotency_key="idem-1",
    )


def test_execute_refuses_an_offer_that_names_no_exchange_and_sends_nothing(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    # The offer's exchange is a required field, so a request carrying an offer that names
    # none is one the client refuses to send, as it refuses every message that breaks its
    # schema. A verifier whose resolver answers for the empty exchange is the only way to
    # hold such an offer: no wire-valid offer has this shape.
    surfaced = unaddressed_offer()
    peer.answer(Answer.json({"ver": ProtocolVersion}))

    with pytest.raises(CallError) as info:
        face.run(client(peer).execute(surfaced, idempotency_key="idem-1"))

    assert info.value.kind is CallErrorKind.MALFORMED
    assert peer.requests == []


def test_execute_mints_a_fresh_idempotency_key_when_none_is_pinned(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    offer, public = signed_offer()
    peer.answer(Answer.json({"ver": ProtocolVersion}))
    sdk = client(peer)
    verified = verified_offer(offer, public)

    face.run(sdk.execute(verified))
    face.run(sdk.execute(verified))

    # A fresh key per call: reusing one would read to the server as a replay of the same
    # purchase, which is a decision only the caller may make.
    assert peer.requests[0].json()["idempotency_key"] != peer.requests[1].json()["idempotency_key"]


# ---------------------------------------------------------------------------
# the offer-derived leg
# ---------------------------------------------------------------------------


def test_a_usage_report_goes_to_the_exchange_the_report_names(
    face: Face, client: ClientFactory, peers: PeerFactory
) -> None:
    home = peers("peer")
    issuer = peers("peer")
    issuer.answer(Answer.json({"ver": ProtocolVersion, "report_id": "r-1"}))
    resolver = FixedEndpoint(issuer.url)
    sdk = client(home, endpoint_resolver=resolver)

    face.run(sdk.report_usage({"exchange": issuer.host, "transaction_id": "t-1"}))

    # Never the configured home Exchange: the destination came off the signed message.
    assert resolver.asked == [issuer.host]
    assert home.requests == []
    assert issuer.only().path == "/fora.v1.ExchangeService/ReportUsage"
    body = issuer.only().json()
    assert isinstance(body["idempotency_key"], str)


def test_an_idempotency_key_the_caller_already_set_is_kept(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(Answer.json({"ver": ProtocolVersion}))
    sdk = client(peer, endpoint_resolver=FixedEndpoint(peer.url))

    face.run(sdk.report_usage({"exchange": peer.host, "idempotency_key": "mine"}))

    # Discarding it would turn each of the caller's retries into a fresh report, which is
    # the double-counting the field exists to prevent.
    assert peer.only().json()["idempotency_key"] == "mine"


def test_a_dispute_is_routed_the_same_way(face: Face, peer: Peer, client: ClientFactory) -> None:
    peer.answer(Answer.json({"ver": ProtocolVersion, "dispute_id": "d-1"}))
    resolver = FixedEndpoint(peer.url)
    sdk = client(peer, endpoint_resolver=resolver)

    face.run(
        sdk.dispute(
            {
                "exchange": peer.host,
                "transaction_id": "t-1",
                "report_id": "r-1",
                "reason": "DISPUTE_REASON_DELIVERY_FAILED",
            }
        )
    )

    assert resolver.asked == [peer.host]
    assert peer.only().path == "/fora.v1.ExchangeService/DisputeTransaction"


@pytest.mark.parametrize("exchange", ["", "{host}/path", "https://{host}"])
def test_only_a_bare_domain_is_resolved_and_nothing_is_sent(
    face: Face, peer: Peer, client: ClientFactory, exchange: str
) -> None:
    peer.answer(Answer.json({}))
    sdk = client(peer, endpoint_resolver=FixedEndpoint(peer.url))

    with pytest.raises(CallError) as info:
        face.run(sdk.report_usage({"exchange": exchange.format(host=peer.host)}))
    err = info.value

    assert err.kind is CallErrorKind.NOT_SENT
    assert peer.requests == []


@pytest.mark.parametrize("exchange", ["exchange.example.", "exchange_example", "[2001:db8::1]"])
def test_the_exchange_host_is_read_as_the_wire_carries_one_and_nothing_is_sent(
    face: Face, peer: Peer, client: ClientFactory, exchange: str
) -> None:
    """A trailing root dot, an underscore and a bracketed IPv6 literal are hosts a URL can
    hold that the wire rule refuses (``is_bare_domain``, Go's ``ParseHost``): each is
    refused as ``invalid_host`` before the resolver is asked, as the Go oracle refuses it,
    even when the resolver would answer."""
    peer.answer(Answer.json({}))
    sdk = client(peer, endpoint_resolver=FixedEndpoint(peer.url))

    with pytest.raises(CallError) as info:
        face.run(sdk.report_usage({"exchange": exchange}))

    assert info.value.kind is CallErrorKind.NOT_SENT
    assert refusal_reason(info.value) == "invalid_host"
    assert peer.requests == []


def test_a_resolver_verdict_is_final_and_its_transport_failure_is_not(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    class Verdict:
        def resolve_endpoint(self, host: str) -> str:
            raise NoEndpointError(f"{host} advertises no endpoint")

    class Flaky:
        def resolve_endpoint(self, host: str) -> str:
            del host  # the resolver fails whatever the host
            raise httpx.ConnectError("connection refused")

    with pytest.raises(CallError) as info:
        face.run(
            client(peer, endpoint_resolver=Verdict()).report_usage({"exchange": "issuer.test"})
        )
    verdict = info.value
    assert verdict.kind is CallErrorKind.NOT_SENT

    # A momentary outage must not read as "we declined to send this, do not retry" — that
    # would permanently drop a usage report.
    with pytest.raises(CallError) as info:
        face.run(client(peer, endpoint_resolver=Flaky()).report_usage({"exchange": "issuer.test"}))
    flaky = info.value
    assert flaky.kind is CallErrorKind.UNREACHABLE


def test_an_unrelated_value_error_from_a_resolver_is_not_a_verdict(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """The invalid-host refusal is a bare ValueError in this port, and the routing leg
    once matched that TYPE. json.JSONDecodeError subclasses ValueError, so an injected
    resolver that could not parse a document had its transport failure reported as a
    permanent verdict — where the oracle and TypeScript both call it retryable. The
    refusal is recognised by its wording now, through the one predicate the account leg
    also uses.
    """

    class Unparsed:
        def resolve_endpoint(self, host: str) -> str:
            del host  # the resolver fails whatever the host
            raise ValueError("expecting value: line 1 column 1 (char 0)")

    with pytest.raises(CallError) as info:
        face.run(
            client(peer, endpoint_resolver=Unparsed()).report_usage({"exchange": "issuer.test"})
        )
    caught = info.value
    assert caught.kind is CallErrorKind.UNREACHABLE


def test_an_unaccepted_manifest_version_is_not_sent(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """A manifest whose version the reader refuses is a VERDICT: the manifest was
    fetched and parsed, and nothing about a retry changes the version served.
    Mirrors the Go taxonomy test for the same refusal."""

    class Refusing:
        def resolve_endpoint(self, host: str) -> str:
            del host  # the resolver fails whatever the host
            raise ManifestVersionRefusedError("ver '2.0' has major 2, accept major 1")

    peer.answer(Answer.json({}))
    with pytest.raises(CallError) as info:
        face.run(
            client(peer, endpoint_resolver=Refusing()).report_usage({"exchange": "issuer.test"})
        )
    err = info.value
    assert err.kind is CallErrorKind.NOT_SENT
    assert isinstance(err.__cause__, ManifestVersionRefusedError)
    assert peer.requests == []
