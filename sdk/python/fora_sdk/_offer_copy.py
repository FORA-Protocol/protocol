"""How ``fora_sdk.core.VerifiedOffer`` keeps its offer to itself.

A VerifiedOffer holds a deep copy of the offer it was minted from and hands out deep
copies of that, so neither the offer a caller passed in nor one it read out can change
what a purchase sends. The Go oracle's ``VerifiedOffer.Offer`` and the TypeScript
``offer`` getter do the same.
"""

from __future__ import annotations

import copy
from typing import Any


def read_offer_copy(self: object, name: str) -> Any:
    """A ``__getattribute__`` that returns a deep copy of the ``offer`` attribute.

    ``VerifiedOffer.__post_init__`` stores what this returns for the offer it was given,
    so the copy it holds is taken at mint.
    """
    value = object.__getattribute__(self, name)
    return copy.deepcopy(value) if name == "offer" else value
