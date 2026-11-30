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

from typing import Any

import pytest
from harness.client import (
    EXCHANGE_A,
    EXCHANGE_B,
    FACE_IDS,
    FACES,
    Face,
    Recorder,
    agent_config,
    broker_config,
    signed_offer,
    verified_offer,
)
from harness.origin import make_key

from fora_sdk.pop import AGENT_KEY_HEADER
from fora_sdk.signedurl import sign_ed25519_signed_url
from fora_sdk.wire import ProtocolVersion

#: Signed by a key no directory publishes, bound to an agent that is not this one, and
#: long expired. The edge would refuse it; the client hands it back regardless.
_UNVERIFIABLE = sign_ed25519_signed_url(
    "https://edge.example/content/asset-1",
    seed=make_key(register=False).seed,
    kid="unknown-key",
    agent_id="someone-else",
    exp=1,
)
#: A CloudFront RSA signed URL: no kid, no agent_id, a signature no Ed25519 check reads.
_CLOUDFRONT = (
    "https://d111111abcdef8.cloudfront.net/content/asset-2"
    "?Expires=4102444800&Signature=c2lnbmF0dXJl&Key-Pair-Id=K2JCJMDEHXQW5F"
)


def _answer(*urls: str) -> dict[str, Any]:
    return {
        "ver": ProtocolVersion,
        "agent_identity_hash": "agent-thumbprint",
        "items": [
            {"offer_id": f"offer-{i}", "transaction_id": f"tx-{i}", "retrieval_endpoint": url}
            for i, url in enumerate(urls)
        ],
    }


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_execute_hands_back_every_url_as_issued(face: Face) -> None:
    offer, public = signed_offer()
    rec = Recorder(_answer(_UNVERIFIABLE, _CLOUDFRONT))
    client = face.client(agent_config(), rec)

    result = face.run(client.execute(verified_offer(offer, public)))

    assert [i.retrieval_endpoint for i in result.items] == [_UNVERIFIABLE, _CLOUDFRONT]
    # One request: the purchase. No key directory is read.
    assert len(rec.seen) == 1


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_the_broker_purchase_hands_back_every_url_as_issued(face: Face) -> None:
    answer = {
        **_answer(_UNVERIFIABLE, _CLOUDFRONT),
        "exchanges": [
            {"exchange": EXCHANGE_A, "offer_ids": ["offer-0"]},
            {"exchange": EXCHANGE_B, "offer_ids": ["offer-1"]},
        ],
    }
    rec = Recorder(answer)
    broker = face.build("BrokerClient", broker_config(), rec)
    offers = [
        verified_offer(*signed_offer(EXCHANGE_A, "offer-0")),
        verified_offer(*signed_offer(EXCHANGE_B, "offer-1")),
    ]

    result = face.run(broker.execute(offers))

    assert [i.retrieval_endpoint for i in result.items] == [_UNVERIFIABLE, _CLOUDFRONT]
    assert len(rec.seen) == 1


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
@pytest.mark.parametrize("url", [_UNVERIFIABLE, _CLOUDFRONT], ids=["ed25519", "cloudfront"])
def test_fetch_dials_the_url_as_given_with_the_agent_proof(face: Face, url: str) -> None:
    edge = Recorder.raw(200, b"bytes", {"content-type": "text/plain"})
    client = face.client(agent_config(), edge)

    content = face.run(client.fetch(url))

    assert content.body == b"bytes"
    (request,) = edge.seen
    assert str(request.url) == url
    # The proof of possession goes out whatever the URL looks like; the edge decides.
    assert request.headers[AGENT_KEY_HEADER]
    assert request.headers["signature"]
