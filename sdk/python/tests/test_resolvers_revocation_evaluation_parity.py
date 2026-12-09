"""Replays revocation-evaluation-vectors.json: whether a resolver hands out the key a
directory lists, for a directory that sets no ``revocation_url``, one on its own origin
(anchored) or one on another host (unanchored), and a list that is served or unreadable.

A list that cannot be read, or one off the directory's origin even when that host serves
it, leaves revocation unevaluated, and the Go oracle's resolvers then refuse with
``revocation_unevaluated``. This SDK still applies the profile 1.0 rule to the off-origin
rows, under which such a list names no channel; its expected failures record that. Each
row drives this SDK's public resolver of the row's face against peers that serve the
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
from harness.origin import Origin, revocations, wba_directory, wba_jwk
from harness.replay import face_outcome

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.keys import Keys


_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "revocation-evaluation-vectors.json")


def test_revocation_evaluation_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


@pytest.mark.parametrize(("pointer", "row"), cases("revocation-evaluation", _CORPUS["vectors"]))
def test_a_resolver_hands_out_the_key_as_the_corpus_records(
    pointer: str,
    row: dict[str, Any],
    origin: Origin,
    peers: Callable[..., Origin],
    keys: Keys,
) -> None:
    clock = Clock()
    key = keys("revocation-evaluation")
    list_host = peers("exchange", Origin) if row["revocation_url"] == "unanchored" else origin
    revocation_url = None if row["revocation_url"] == "none" else list_host.revocation_url()
    origin.directory(
        wba_directory([wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + HOUR)], revocation_url=revocation_url)
    )
    if row["list"] == "served":
        list_host.revocations(revocations(ANCHOR, []))

    got, failure = face_outcome(row["face"], origin, clock.now, key)
    assert got == expected_outcome(pointer, row["outcome"]), f"{pointer}: {failure!r}"
