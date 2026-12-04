"""The FORA client's discover verb (Python side) — mirror of sdk/ts/tests/client.test.ts:
the answer it reads, the signing window it stamps and the failures it classifies.

Driven against a peer on the peer network, through the client the SDK builds: what is under
test is the protocol behaviour — the path, the envelope, the routing, the verification and the
failure taxonomy — not httpx.

BOTH faces run every case. The async client is the core and the sync module is a facade
over a blocking httpx client, and the whole point of that arrangement is that they cannot
disagree; parametrizing the suite over the two is what holds it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clients import ClientFactory, discover_query
from harness.exchange import (
    EXCHANGE_HOST,
    offer_verifier,
    signed_offer,
)
from harness.verbs import verb_answer

from fora_sdk.client import NOT_CANONICAL_WIRE_NAMING, CallError
from fora_sdk.client.errors import CallErrorKind

if TYPE_CHECKING:
    from harness.agent import Agent
    from harness.faces import Face
    from harness.peers import Peer
    from harness.refusals import RefusedMatcher

# ---------------------------------------------------------------------------
# discover
# ---------------------------------------------------------------------------


def test_addresses_the_connect_unary_path_and_stamps_the_envelope(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    peer.answer(Answer.json(verb_answer()))
    face.run(client(peer).discover(discover_query()))

    request = peer.only()
    assert request.path == "/fora.v1.ExchangeService/DiscoverResources"
    assert request.header("content-type") == "application/json"
    assert request.header("connect-protocol-version") == "1"
    # The signing face runs over the exact body bytes.
    assert request.header("signature-input") is not None
    body = peer.only().json()
    assert body["ver"] == "1.0"
    assert body["requester"] == agent.requester
    # The recipient is the caller's to state. A value the transport filled in from the
    # address it was already dialling would restate the dial target, not check it.
    assert body["exchange"] == EXCHANGE_HOST


def test_a_value_the_caller_set_wins_and_the_caller_message_is_untouched(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(Answer.json(verb_answer()))
    mine = {"id": "someone-else", "domain": "other.test", "type": "REQUESTER_TYPE_AGENT"}
    query = {"ver": "9.9", "exchange": EXCHANGE_HOST, "requester": mine}
    sdk = client(peer)

    face.run(sdk.discover(query))

    body = peer.only().json()
    assert body["ver"] == "9.9"
    assert body["requester"] == mine
    assert query == {"ver": "9.9", "exchange": EXCHANGE_HOST, "requester": mine}


def _answer_with(peer: Peer, **fields: Any) -> None:
    """Make the peer answer a verb with ``fields`` on top of the standard answer."""
    peer.answer(Answer.json({**verb_answer(), **fields}))


def test_every_requested_uri_keeps_its_group_and_its_reason(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    offer, public = signed_offer()
    _answer_with(
        peer,
        offer_groups=[
            {"uri": "https://site.test/a", "offers": [offer]},
            {
                "uri": "https://site.test/b",
                "absence_reason": "OFFER_ABSENCE_REASON_TEMPORARILY_UNAVAILABLE",
            },
        ],
    )
    sdk = client(peer, verifier=offer_verifier(public))

    result = face.run(sdk.discover({"exchange": EXCHANGE_HOST}))

    assert len(result.groups) == 2
    assert len(result.groups[0].result.verified) == 1
    # The reason is an ANSWER: the agent can tell "retry later" from "give up" only because
    # the reason survived.
    assert result.groups[1].absence_reason == "OFFER_ABSENCE_REASON_TEMPORARILY_UNAVAILABLE"
    assert result.exchange == EXCHANGE_HOST


def test_grouped_and_flat_lists_are_alternatives_never_both(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    offer, public = signed_offer()
    _answer_with(
        peer,
        offer_groups=[{"uri": "https://site.test/a", "offers": [offer]}],
        offers=[offer],  # the same offer, mirrored
    )
    sdk = client(peer, verifier=offer_verifier(public))

    result = face.run(sdk.discover({"exchange": EXCHANGE_HOST}))

    assert len(result.groups) == 1
    assert len(result.verified()) == 1


def test_a_flat_answer_is_attributed_only_for_a_single_uri_query(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    offer, public = signed_offer()
    peer.answer(Answer.json({**verb_answer(), "offers": [offer]}))

    sdk = client(peer, verifier=offer_verifier(public))

    single = face.run(sdk.discover(discover_query()))
    assert single.groups[0].uri == discover_query()["uris"][0]

    multi = face.run(
        sdk.discover(
            {"exchange": EXCHANGE_HOST, "uris": ["https://site.test/a", "https://site.test/b"]}
        )
    )
    # The SDK does not invent an attribution the wire never made.
    assert multi.groups[0].uri == ""


def test_an_offer_whose_key_does_not_resolve_is_rejected_not_dropped(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    offer, _ = signed_offer()
    peer.answer(
        Answer.json(
            {
                **verb_answer(),
                "offer_groups": [{"uri": "https://site.test/a", "offers": [offer]}],
            }
        )
    )
    sdk = client(peer)

    result = face.run(sdk.discover({"exchange": EXCHANGE_HOST}))

    assert result.groups[0].result.verified == []
    assert len(result.groups[0].result.rejected) == 1


def test_a_wire_offer_carrying_emitted_zero_values_still_verifies(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """The emitted wire form is NOT the signed form, and the client inverts it.

    A FORA Exchange serves proto-JSON with EmitUnpopulated, so what arrives carries
    zero-valued scalars and empty repeateds the signature never covered. Verifying the
    wire object as-is fails every genuine offer.
    """
    offer, public = signed_offer()
    wire = {**offer, "ext_critical": [], "attestations": [], "previews": []}
    peer.answer(
        Answer.json(
            {
                **verb_answer(),
                "offer_groups": [{"uri": "https://site.test/a", "offers": [wire]}],
            }
        )
    )
    sdk = client(peer, verifier=offer_verifier(public))

    result = face.run(sdk.discover({"exchange": EXCHANGE_HOST}))

    assert len(result.groups[0].result.verified) == 1, (
        result.groups[0].result.rejected[0].reason if result.groups[0].result.rejected else ""
    )


# ---------------------------------------------------------------------------
# the freshness window, on the wire
# ---------------------------------------------------------------------------
#
# ``ClientConfig.sign_window`` is the knob the signing tier already had and the client
# had no way to reach. It is asserted on the BYTES THE PEER SEES rather than on the
# config field, because an assertion that the option was set would pass against a client
# that then dropped it on the way to the signer — which is the defect this closes.
#
# It is the documented remedy for repeat ``get_account_status`` calls: that request
# carries no varying field, so two calls to one Exchange inside a wall-clock second sign
# identical bytes and a peer screening replays refuses the second. Driven here through
# discover, because what is under test is that the window reaches the signature at all.


def test_sign_window_reaches_the_emitted_signature(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    created, expires = 1_700_000_000, 1_700_000_030
    peer.answer(Answer.json(verb_answer()))
    sdk = client(peer, sign_window=lambda: (created, expires))

    face.run(sdk.discover(discover_query()))

    emitted = peer.requests[0].header("signature-input") or ""
    assert f"created={created}" in emitted, emitted
    assert f"expires={expires}" in emitted, emitted


def test_sign_window_defaults_when_unset(face: Face, peer: Peer, client: ClientFactory) -> None:
    """So the window is a default and not a requirement."""
    peer.answer(Answer.json(verb_answer()))
    sdk = client(peer)

    face.run(sdk.discover(discover_query()))

    emitted = peer.requests[0].header("signature-input") or ""
    assert "created=" in emitted and "expires=" in emitted, emitted


# ---------------------------------------------------------------------------
# reading an answer
# ---------------------------------------------------------------------------


def test_a_camel_case_body_is_refused_rather_than_parsed_away(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    # What a stock connect-go server serves: no snake_case codec registered. The generated
    # model would ignore offerGroups and answer an empty, successful result.
    peer.answer(
        Answer.json(
            {
                **verb_answer(),
                "offerGroups": [{"uri": "https://site.test/a", "offers": []}],
            }
        )
    )

    with pytest.raises(CallError) as info:
        face.run(client(peer).discover(discover_query()))
    failure = info.value

    assert failure.kind is CallErrorKind.MALFORMED
    assert failure.reason_of() == NOT_CANONICAL_WIRE_NAMING


def test_a_connect_error_envelope_becomes_the_typed_failure(
    face: Face, peer: Peer, client: ClientFactory, refused: RefusedMatcher
) -> None:
    peer.answer(
        Answer.json(
            {
                "code": "permission_denied",
                "message": "balance too low",
                "details": [
                    {
                        "type": "fora.v1.ErrorDetail",
                        # The binary ErrorDetail the debug projection below describes.
                        "value": "Cg9iYWxhbmNlIHRvbyBsb3cSF2ZvcmEudjEuRXhjaGFuZ2VTZXJ2aWNlUgIIAg",
                        "debug": {
                            "domain": "fora.v1.ExchangeService",
                            "message": "balance too low",
                            "transactionDenial": {"reason": "DENIAL_REASON_INSUFFICIENT_BALANCE"},
                        },
                    }
                ],
            },
            status=403,
        )
    )

    with refused("permission_denied") as info:
        face.run(client(peer).discover(discover_query()))
    err = info.value

    assert err.kind is CallErrorKind.REFUSED
    assert err.status == 403
    assert err.detail is not None and err.detail.transaction_denial is not None
    assert err.detail.transaction_denial.reason.value == "DENIAL_REASON_INSUFFICIENT_BALANCE"


def test_a_peer_that_never_reached_a_verdict_is_unreachable(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(Answer.json({"code": "unavailable", "message": "draining"}, status=503))

    with pytest.raises(CallError) as info:
        face.run(client(peer).discover(discover_query()))
    failure = info.value
    assert failure.kind is CallErrorKind.UNREACHABLE


def test_a_redirect_is_reported_rather_than_followed(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(Answer.json({"code": "unknown"}, status=302))

    with pytest.raises(CallError) as info:
        face.run(client(peer).discover(discover_query()))
    failure = info.value
    # Unreachable, not refused: this client did not follow the hop, so the call never
    # reached a server that could decline it — and a redirect body carries nothing to read
    # as a verdict, even when it happens to look like a Connect envelope.
    assert failure.kind is CallErrorKind.UNREACHABLE
    assert failure.status == 302
    # One request: the hop was not taken.
    peer.only()
