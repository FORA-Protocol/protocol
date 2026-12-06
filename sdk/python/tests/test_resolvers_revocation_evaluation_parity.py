"""Replays revocation-evaluation-vectors.json: whether a resolver hands out the key a
directory lists, for a directory that sets no ``revocation_url``, one on its own host
(anchored) or one on another host (unanchored), and a list that is served or unreadable.

An anchored list that cannot be read leaves revocation unevaluated, and the Go oracle's
resolvers then refuse with ``revocation_unevaluated``; an unanchored one names no channel.
Each row drives this SDK's public resolver of the row's face against peers that serve the
directory and, when the row says so, the list. A row this port does not meet is held to the
outcome its expected-failure entry records.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.clocks import ANCHOR, HOUR, Clock
from harness.corpus import (
    ACCEPTED,
    GO_RESOLVERS_TESTDATA,
    cases,
    expected_outcome,
    load_json,
    outcome_of,
)
from harness.faces import run_async
from harness.origin import revocations, wba_directory, wba_jwk

from fora_sdk import WBAKeyResolverOptions, refusal_reason
from fora_sdk.resolvers import (
    CachedOfferKeyResolver,
    WBAKeyResolver,
    create_wba_offer_directory_fetch,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.keys import Keys
    from harness.origin import Origin


_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "revocation-evaluation-vectors.json")


def test_revocation_evaluation_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


@pytest.mark.parametrize(("pointer", "row"), cases("revocation-evaluation", _CORPUS["vectors"]))
def test_a_resolver_hands_out_the_key_as_the_corpus_records(
    pointer: str,
    row: dict[str, Any],
    origin: Origin,
    origins: Callable[..., Origin],
    own_client: Callable[..., Any],
    keys: Keys,
) -> None:
    clock = Clock()
    key = keys("revocation-evaluation")
    list_host = origins() if row["revocation_url"] == "unanchored" else origin
    revocation_url = None if row["revocation_url"] == "none" else list_host.revocation_url()
    origin.directory(
        wba_directory([wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + HOUR)], revocation_url=revocation_url)
    )
    if row["list"] == "served":
        list_host.revocations(revocations(ANCHOR, []))

    handed_out = False
    failure: BaseException | None = None
    try:
        if row["face"] == "wba_key_resolver":
            options = WBAKeyResolverOptions(http=own_client(origin), now=clock.now)
            handed_out = WBAKeyResolver(options).resolve(key.thumbprint, origin.url) == key.public
        else:
            cache = CachedOfferKeyResolver(
                fetch=create_wba_offer_directory_fetch(http=own_client(origin)), now=clock.now
            )
            handed_out = run_async(cache.prefetch([origin.host])).get(origin.host) == key.public
    except Exception as raised:  # the refusal is classified, not handled
        failure = raised

    got = ACCEPTED if handed_out else outcome_of(False, refusal_reason(failure))
    assert got == expected_outcome(pointer, row["outcome"]), f"{pointer}: {failure!r}"
