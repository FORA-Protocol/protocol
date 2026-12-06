"""A message the verbs would refuse is sent through the L1 signing transport instead.

The verb clients check every message they send, with no way to turn that off, so a harness
that needs a malformed body on the wire signs it with ``SigningTransport.sign_outbound`` and
sends it over its own HTTP client, then reads the answer with ``check_strict``. Both halves
run against a peer that verifies the RFC 9421 signature with the SDK's own verifier, so
"sent unchanged" also means "signed over exactly those bytes".
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from harness.answers import Answer
from harness.exchange import DISCOVER_PATH, EXCHANGE_HOST
from harness.verbs import verb_answer

from fora_sdk.client import CallError, CallErrorKind
from fora_sdk.strict import StrictViolationError, check_strict

if TYPE_CHECKING:
    from harness.agent import Agent
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

#: A body the SDK would never build: a field of the wrong type, an unknown member, and
#: whitespace its own serializer never writes.
_MALFORMED = f'{{ "exchange": "{EXCHANGE_HOST}", "uris": "not-a-list", "surprise": true }}'.encode()


def test_a_hand_built_body_is_signed_and_sent_unchanged_and_its_answer_read_strictly(
    peer: Peer, agent: Agent, own_client: ClientFactory
) -> None:
    peer.verify_with(agent.resolver())
    peer.answer(Answer.json({**verb_answer(), "surprise": 1}))
    url = peer.url_for(DISCOVER_PATH)
    signed = agent.signer().sign_outbound(method="POST", url=url, body=_MALFORMED, authorization="")

    response = own_client(peer).post(
        url, content=_MALFORMED, headers={"content-type": "application/json", **signed.headers}
    )

    # The peer verified the signature over the bytes it received, which are the given ones.
    assert response.status_code == 200
    assert peer.only().body == _MALFORMED
    with pytest.raises(StrictViolationError, match="surprise"):
        check_strict("fora.v1.ResourceResponse", response.json())


def test_the_verb_refuses_the_same_body_and_sends_nothing(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """The control: what the transport above sends, a verb refuses before it is signed."""
    peer.answer(Answer.json(verb_answer()))
    message = {"exchange": EXCHANGE_HOST, "uris": "not-a-list", "surprise": True}

    with pytest.raises(CallError) as info:
        face.run(client(peer).discover(message))

    assert info.value.kind is CallErrorKind.MALFORMED
    assert peer.requests == []
