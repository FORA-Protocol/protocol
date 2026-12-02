"""A VerifiedOffer holds its own copy of the offer it was minted from (mirror of the Go
oracle's sdk/go/connect/verified_offer_copy_test.go).

Neither the offer the caller passed to ``Verifier.sort`` or ``RejectedOffer.unsafe``, nor
the offer ``.offer`` hands out, can change it afterwards, so ``execute`` sends the offer
exactly as it was minted.
"""

from __future__ import annotations

from typing import Any

import pytest
from test_client import FACES, Face, Recorder, _config, _signed_offer, _verified

from fora_sdk.core import RejectedOffer, VerifiedOffer

_IDS = [f.name for f in FACES]


def _sorted() -> tuple[VerifiedOffer, dict[str, Any]]:
    offer, public = _signed_offer()
    return _verified(public, offer), offer


def _escaped() -> tuple[VerifiedOffer, dict[str, Any]]:
    offer, _public = _signed_offer()
    return RejectedOffer(offer=offer, reason="caller's choice").unsafe(), offer


@pytest.mark.parametrize("face", FACES, ids=_IDS)
@pytest.mark.parametrize("mint", [_sorted, _escaped], ids=["Verifier.sort", "RejectedOffer.unsafe"])
def test_a_verified_offer_is_not_changed_through_the_offers_it_was_minted_from_or_hands_out(
    face: Face, mint: Any
) -> None:
    verified, source = mint()
    want = source["offer_id"]

    source["offer_id"] = "changed-at-the-source"
    verified.offer["offer_id"] = "changed-through-offer"

    assert verified.offer["offer_id"] == want
    rec = Recorder({"ver": "1.0"})
    face.run(face.client(_config(), rec).execute(verified))
    assert rec.body(0)["items"][0]["offer"]["offer_id"] == want
