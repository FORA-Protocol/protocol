"""Replays directory-signature-vectors.json: whether a resolver hands out the key a
directory lists when the directory's response carries no response signature
(``unsigned``), or one signed by the listed key for a window that ended an hour before
the resolver's clock (``stale_signature``).

A verifier does not check a directory's response signature, so each row resolves. Each
row drives this SDK's public resolver of the row's face against a peer that serves the
directory, and compares the outcome.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clocks import ANCHOR, HOUR, Clock
from harness.corpus import (
    GO_RESOLVERS_TESTDATA,
    cases,
    expected_outcome,
    load_json,
)
from harness.origin import wba_directory, wba_jwk
from harness.replay import face_outcome

from fora_sdk.resolvers import WBA_DIRECTORY_MEDIA_TYPE

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.keys import Keys
    from harness.origin import Origin


_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "directory-signature-vectors.json")

#: The window of a stale response signature, in unix seconds: it ended an hour before
#: the resolver's clock.
_STALE = (int((ANCHOR - 2 * HOUR).timestamp()), int((ANCHOR - HOUR).timestamp()))


def test_directory_signature_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


@pytest.mark.parametrize(("pointer", "row"), cases("directory-signature", _CORPUS["vectors"]))
def test_a_resolver_hands_out_the_key_whatever_the_response_signature(
    pointer: str,
    row: dict[str, Any],
    origin: Origin,
    own_client: Callable[..., Any],
    keys: Keys,
) -> None:
    clock = Clock()
    key = keys("directory-signature")
    directory = wba_directory([wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + HOUR)])
    if row["response"] == "unsigned":
        origin.directory(Answer.json(directory, headers={"content-type": WBA_DIRECTORY_MEDIA_TYPE}))
    else:
        origin.directory(directory, window=_STALE)

    got = face_outcome(row["face"], origin, own_client(origin), clock.now, key)
    assert got == expected_outcome(pointer, row["outcome"]), pointer
