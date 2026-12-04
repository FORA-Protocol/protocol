"""A VerifiedOffer holds its own copy of the offer it was minted from, and the API mints
one only in the core (mirror of the Go oracle's sdk/go/connect/verified_offer_copy_test.go).

Neither the offer the caller passed to ``Verifier.sort`` or ``RejectedOffer.unsafe``, nor
the offer ``.offer`` hands out, can change it afterwards, nested fields included, and a
change the caller makes while ``sort`` checks the offer does not reach what was verified.
So ``execute`` sends the offer exactly as it was minted. ``dataclasses.replace`` and a
reused token cannot build one.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.exchange import signed_offer, verified_offer

from fora_sdk import RefusalError
from fora_sdk.client import CallError
from fora_sdk.core import Mode, OfferKeyResolver, RejectedOffer, VerifiedOffer
from fora_sdk.wire import ProtocolVersion

if TYPE_CHECKING:
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

_PRICING = {"model": "PRICING_MODEL_FLAT", "rate": "0.05", "currency": "USD"}


class _ChangingResolver(OfferKeyResolver):
    """Resolves the Exchange's key and, while it does, changes the caller's offer: the
    check runs between the copy and the mint."""

    def __init__(self, public: bytes, source: dict[str, Any]) -> None:
        self._public = public
        self._source = source

    def resolve(self, exchange: str) -> bytes | None:
        assert exchange, "the verifier asks for the key of a named Exchange"
        self._source["pricing"]["rate"] = "0.00"
        return self._public


def _mint(how: str, offer: dict[str, Any], public: bytes) -> VerifiedOffer:
    if how == "Verifier.sort strict":
        return verified_offer(offer, public)
    if how == "Verifier.sort off":
        return verified_offer(offer, mode=Mode.OFF)
    if how == "RejectedOffer.unsafe":
        return RejectedOffer(offer=offer, reason="caller's choice").unsafe()
    assert how == "Verifier.sort strict, changed during the check", how
    return verified_offer(offer, resolver=_ChangingResolver(public, offer))


_MINTS = [
    "Verifier.sort strict",
    "Verifier.sort off",
    "RejectedOffer.unsafe",
    "Verifier.sort strict, changed during the check",
]


@pytest.mark.parametrize("how", _MINTS)
def test_a_verified_offer_is_not_changed_through_the_offers_it_was_minted_from_or_hands_out(
    face: Face, how: str, peer: Peer, client: ClientFactory
) -> None:
    source, public = signed_offer(pricing=dict(_PRICING))
    verified = _mint(how, source, public)

    source["offer_id"], source["pricing"]["rate"] = "changed-at-the-source", "0.01"
    read = verified.offer
    read["offer_id"], read["pricing"]["rate"] = "changed-through-offer", "0.02"

    assert (verified.offer["offer_id"], verified.offer["pricing"]["rate"]) == ("offer-1", "0.05")
    peer.answer(Answer.json({"ver": ProtocolVersion}))
    face.run(client(peer).execute(verified))
    sent = peer.only().json()["items"][0]["offer"]
    assert (sent["offer_id"], sent["pricing"]["rate"]) == ("offer-1", "0.05")


def test_a_verified_offer_cannot_be_built_around_the_guard() -> None:
    source, _public = signed_offer()
    verified = RejectedOffer(offer=source, reason="caller's choice").unsafe()

    with pytest.raises(TypeError, match="minted only by"):
        dataclasses.replace(verified, offer={"offer_id": "forged"})
    with pytest.raises(TypeError, match="minted only by"):
        VerifiedOffer({"offer_id": "forged"}, verified._token)


def test_an_item_that_is_not_a_minted_verified_offer_is_refused_before_sending(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    offer, _public = signed_offer()
    peer.answer(Answer.json({"ver": ProtocolVersion}))

    with pytest.raises(CallError) as caught:
        face.run(client(peer).execute([offer]))

    assert isinstance(caught.value.cause, RefusalError)
    assert caught.value.cause.reason == "no_offer"
    assert "is not a VerifiedOffer the core minted" in str(caught.value.cause)
    assert peer.requests == []
