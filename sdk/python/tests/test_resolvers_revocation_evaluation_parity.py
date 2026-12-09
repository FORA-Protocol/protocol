"""Replays revocation-evaluation-vectors.json: whether a resolver hands out the key a
directory lists, for a directory that sets no ``revocation_url``, one on its own origin
(anchored) or one on another host (unanchored), and a list that is served, unreadable, or
served naming the key and then replaced by a list that carries no ``as_of`` and names
nothing, which the resolver reads two hours on (``as_of`` is optional, so that list replaces
the first and the key resolves).

A list that cannot be read, or one off the directory's origin even when that host serves
it, leaves revocation unevaluated, and the Go oracle's resolvers then refuse with
``revocation_unevaluated``. This SDK still applies the profile 1.0 rule to the off-origin
rows, under which such a list names no channel; its expected failures record that. Each
row drives this SDK's public resolver of the row's face against peers that serve the
directory and, when the row says so, the list, and compares the token of the refusal.
"""

from __future__ import annotations

from contextlib import suppress
from typing import TYPE_CHECKING, Any

import pytest
from harness.clocks import ANCHOR, HOUR, Clock
from harness.corpus import (
    GO_RESOLVERS_TESTDATA,
    cases,
    expected_outcome,
    load_json,
)
from harness.origin import (
    Origin,
    face_outcome,
    face_resolver,
    face_verdict,
    long_jwk,
    revocations,
    wba_directory,
)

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
    # The key stays valid long after ANCHOR, so a row that reads the directory again later
    # still finds it active.
    origin.directory(wba_directory([long_jwk(key.x)], revocation_url=revocation_url))
    if row["list"] == "served":
        list_host.revocations(revocations(ANCHOR, []))
    if row["list"] != "replaced_without_as_of":
        got, failure = face_outcome(row["face"], origin, clock, key)
        assert got == expected_outcome(pointer, row["outcome"]), f"{pointer}: {failure!r}"
        return

    list_host.revocations(revocations(ANCHOR, [key.thumbprint]))
    with face_resolver(row["face"], origin, clock, key) as resolve:
        handed_out = None
        with suppress(Exception):  # a refusal, or an answer of no key, hands nothing out
            handed_out = resolve()
        assert handed_out != key.public, f"{pointer}: the first list names the key"
        list_host.revocations({})
        # Past every resolver's cache lifetime, so the next resolve reads the directory and
        # its list again.
        clock.advance(2 * HOUR)
        got, failure = face_verdict(row["face"], key, resolve)
    assert got == expected_outcome(pointer, row["outcome"]), f"{pointer}: {failure!r}"
