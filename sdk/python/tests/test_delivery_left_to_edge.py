"""Delivery URLs are checked by the delivery edge, not by the agent's client.

An Exchange answers a purchase with one signed retrieval URL per item. The edge in front
of the content verifies it: the URL signature, and the agent binding against the proof of
possession the agent presents. An edge that cannot check the binding (CloudFront with its
pre-arranged RSA key pair) checks its own signature and treats the URL as a bearer token.

So ``execute`` hands the URLs back exactly as the Exchange issued them, and ``fetch``
dials one as given with the agent's proof attached. Neither refuses a URL the client
cannot read: by the time the answer arrives the Exchange has already charged, and a
local refusal would lose the purchase answer.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.exchange import EXCHANGE_A, EXCHANGE_B, issue, signed_offer, verified_offer

from fora_sdk.pop import AGENT_KEY_HEADER
from fora_sdk.signedurl import sign_ed25519_signed_url
from fora_sdk.wire import ProtocolVersion

if TYPE_CHECKING:
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.keys import Keys
    from harness.peers import Peer

#: A CloudFront RSA signed URL's query: no kid, no agent_id, a signature no Ed25519 check reads.
_CLOUDFRONT_QUERY = "?Expires=4102444800&Signature=c2lnbmF0dXJl&Key-Pair-Id=K2JCJMDEHXQW5F"


def _unverifiable(peer: Peer, keys: Keys) -> str:
    """Signed by a key no directory publishes, bound to an agent that is not this one, and
    long expired. The edge would refuse it; the client hands it back regardless."""
    return sign_ed25519_signed_url(
        peer.url_for("/content/asset-1"),
        seed=keys("unlisted-delivery").seed,
        kid="unknown-key",
        agent_id="someone-else",
        exp=1,
    )


def _cloudfront(peer: Peer) -> str:
    return peer.url_for("/content/asset-2" + _CLOUDFRONT_QUERY)


def _answer(*urls: str) -> dict[str, Any]:
    return {
        "ver": ProtocolVersion,
        "agent_identity_hash": "agent-thumbprint",
        "items": [
            {"offer_id": f"offer-{i}", "transaction_id": f"tx-{i}", "retrieval_endpoint": url}
            for i, url in enumerate(urls)
        ],
    }


def test_execute_hands_back_every_url_as_issued(
    face: Face, peer: Peer, client: ClientFactory, keys: Keys
) -> None:
    offer, public = signed_offer()
    urls = [_unverifiable(peer, keys), _cloudfront(peer)]
    peer.answer(Answer.json(_answer(*urls)))
    sdk = client(peer)

    result = face.run(sdk.execute(verified_offer(offer, public)))

    assert [i.retrieval_endpoint for i in result.items] == urls
    # One request: the purchase. No key directory is read.
    peer.only()


def test_the_broker_purchase_hands_back_every_url_as_issued(
    face: Face, peer: Peer, client: ClientFactory, keys: Keys
) -> None:
    urls = [_unverifiable(peer, keys), _cloudfront(peer)]
    answer = {
        **_answer(*urls),
        "exchanges": [
            {"exchange": EXCHANGE_A, "offer_ids": ["offer-0"]},
            {"exchange": EXCHANGE_B, "offer_ids": ["offer-1"]},
        ],
    }
    peer.answer(Answer.json(answer))
    broker = client(peer, role="broker")
    offers = [issue("exchange-a", "offer-0").verified, issue("exchange-b", "offer-1").verified]

    result = face.run(broker.execute(offers))

    assert [i.retrieval_endpoint for i in result.items] == urls
    peer.only()


@pytest.mark.parametrize("kind", ["ed25519", "cloudfront"])
def test_fetch_dials_the_url_as_given_with_the_agent_proof(
    face: Face, peer: Peer, client: ClientFactory, keys: Keys, kind: str
) -> None:
    url = _unverifiable(peer, keys) if kind == "ed25519" else _cloudfront(peer)
    peer.answer(Answer.bytes(b"bytes", headers={"content-type": "text/plain"}))
    sdk = client(peer)

    content = face.run(sdk.fetch(url))

    assert content.body == b"bytes"
    (request,) = peer.requests
    assert request.url == url
    # The proof of possession goes out whatever the URL looks like; the edge decides.
    assert request.header(AGENT_KEY_HEADER)
    assert request.header("signature")
