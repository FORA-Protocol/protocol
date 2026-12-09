"""Replays revocation-evaluation-vectors.json: whether a resolver hands out the key a
directory lists, for a directory that sets no ``revocation_url``, one on its own host
(anchored) or one on another host (unanchored), and a list that is served or unreadable.

An anchored list that cannot be read leaves revocation unevaluated, and the Go oracle's
resolvers then refuse with ``revocation_unevaluated``; an unanchored one names no channel.
Each row drives this SDK's public resolver of the row's face against peers that serve the
directory and, when the row says so, the list, and compares the token of the refusal.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.clocks import ANCHOR, HOUR, Clock
from harness.corpus import (
    GO_RESOLVERS_TESTDATA,
    cases,
    expected_outcome,
    load_json,
)
from harness.origin import revocations, wba_directory, wba_jwk
from harness.replay import face_outcome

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

    got = face_outcome(row["face"], origin, own_client(origin), clock.now, key)
    assert got == expected_outcome(pointer, row["outcome"]), pointer
