"""``CallError.code``: the Connect code a peer's answer carried, as its own field.

``reason`` already holds the peer's token, which for an RPC answer is the Connect code and
for a delivery edge is the edge's own refusal word. A caller that wants to branch on the
Connect code specifically had to know which of the two it was looking at. ``code`` is set
exactly where a Connect code exists: a Connect error envelope, and a non-JSON non-2xx
answer whose code is derived from the status the way connect-go derives it. Everywhere
else it is ``None``: a redirect the client refused to follow, a failure that happened
before anything was sent, a 2xx that was not JSON, and the content leg, which speaks the
edge's vocabulary rather than Connect's.

Driven through the client verbs on both faces, against the shared corpora the Go oracle
captured from a real connect-go client and handler.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clients import ClientFactory, discover_query
from harness.corpus import GO_CONNECT_TESTDATA, load_json, row_refusal

from fora_sdk import CallErrorFields
from fora_sdk.client import CallError, CallErrorKind

if TYPE_CHECKING:
    from harness.faces import Face
    from harness.peers import Peer
    from harness.refusals import RefusedMatcher

_ENVELOPES = load_json(GO_CONNECT_TESTDATA / "connect-error-vectors.json")["vectors"]
_GATEWAYS = load_json(GO_CONNECT_TESTDATA / "transport-failure-vectors.json")["transport_failures"]


# ---------------------------------------------------------------------------
# The two sites that carry a Connect code
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("vector", _ENVELOPES, ids=[v["name"] for v in _ENVELOPES])
def test_a_connect_envelope_sets_code_to_its_connect_code(
    face: Face, peer: Peer, client: ClientFactory, vector: dict[str, Any]
) -> None:
    peer.answer(
        Answer.bytes(
            json.dumps(vector["envelope"]).encode(),
            vector["http_status"],
            {"content-type": "application/json"},
        )
    )

    with pytest.raises(CallError) as caught:
        face.run(client(peer).discover(discover_query()))
    failure = caught.value

    assert failure.code == vector["code"]
    # ``reason`` is unchanged by the new field: still the peer's token.
    assert failure.reason == vector["code"]
    assert failure.status == vector["http_status"]


@pytest.mark.parametrize("vector", _GATEWAYS, ids=[v["name"] for v in _GATEWAYS])
def test_an_answer_not_from_the_service_sets_the_code_its_status_implies(
    face: Face, peer: Peer, client: ClientFactory, vector: dict[str, Any]
) -> None:
    """A gateway's HTML page, an empty body, an envelope with no code: connect-go derives
    the code from the status in each case, and so does this client."""
    peer.answer(Answer.bytes(vector["body"].encode(), vector["status"]))

    with pytest.raises(CallError) as caught:
        face.run(client(peer).discover(discover_query()))
    failure = caught.value

    assert failure.code == row_refusal(vector)
    assert failure.reason == row_refusal(vector)
    assert failure.kind is CallErrorKind[vector["kind"].upper()]


# ---------------------------------------------------------------------------
# Everywhere else, code is None
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_refused_redirect_carries_no_code(
    face: Face, peer: Peer, client: ClientFactory, status: int
) -> None:
    peer.answer(
        Answer.bytes(
            json.dumps({"code": "permission_denied"}).encode(),
            status,
            {"location": "https://elsewhere.test/"},
        )
    )

    with pytest.raises(CallError) as caught:
        face.run(client(peer).discover(discover_query()))
    failure = caught.value

    assert failure.kind is CallErrorKind.UNREACHABLE
    assert failure.status == status
    assert failure.code is None


def test_a_2xx_that_is_not_json_carries_no_code(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(Answer.bytes(b"<html>not json</html>"))

    with pytest.raises(CallError) as caught:
        face.run(client(peer).discover(discover_query()))
    failure = caught.value

    assert failure.kind is CallErrorKind.MALFORMED
    assert failure.code is None


def test_a_request_refused_before_sending_carries_no_code(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(Answer.bytes(b"{}"))

    # No recipient: the generated schema refuses the message before it is signed.
    with pytest.raises(CallError) as caught:
        face.run(client(peer).discover({}))
    failure = caught.value

    assert failure.kind is CallErrorKind.MALFORMED
    assert failure.code is None
    assert peer.requests == []


class _FailingSigner:
    def sign_outbound(self, **_kwargs: Any) -> Any:
        raise RuntimeError("custody declined")


def test_a_signature_that_could_not_be_made_carries_no_code(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(Answer.bytes(b"{}"))

    with pytest.raises(CallError) as caught:
        face.run(client(peer, signer=_FailingSigner()).discover(discover_query()))
    failure = caught.value

    assert failure.kind is CallErrorKind.NOT_SIGNABLE
    assert failure.code is None
    assert peer.requests == []


def test_an_edge_refusal_on_the_content_leg_carries_no_code(
    face: Face, peer: Peer, client: ClientFactory, refused: RefusedMatcher
) -> None:
    """The edge answers in its own vocabulary. "expired" is its token, carried in
    ``reason``; it is not a Connect code and must not appear as one."""
    peer.answer(
        Answer.bytes(
            json.dumps({"error": "denied", "reason": "expired"}).encode(),
            403,
            {"content-type": "application/json"},
        )
    )
    with refused("expired") as info:
        face.run(client(peer).fetch(peer.url_for("/doc")))
    caught = info.value

    assert caught.kind is CallErrorKind.REFUSED
    assert caught.code is None


# ---------------------------------------------------------------------------
# The constructor
# ---------------------------------------------------------------------------


def test_the_constructor_defaults_code_to_none_and_keeps_a_given_one() -> None:
    assert CallError(CallErrorKind.MALFORMED, "discover").code is None
    given = CallError(
        CallErrorKind.REFUSED,
        "discover",
        CallErrorFields(status=403, reason="permission_denied", code="permission_denied"),
    )
    assert given.code == "permission_denied"
    assert given.reason == "permission_denied"
