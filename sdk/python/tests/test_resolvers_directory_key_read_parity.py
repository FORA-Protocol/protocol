"""Replays directory-key-read-vectors.json: whether a resolver hands out the valid key a
key directory lists when the directory, served as is, has one fault: another key listed
first whose ``x`` is a number (``mistyped_key_beside_valid``) or that encodes a point of
low order (``low_order_key_beside_valid``); a ``keys`` member that is the valid key itself
rather than an array (``keys_not_array``); or a ``revocation_url`` that is a number
(``mistyped_revocation_url``).

Each key is decided on its own, so the valid key resolves beside a bad one, and a body
that is not a key set is a discovery failure, reported as ``document_unavailable``. Each
row serves the row's ``directory`` from a peer and resolves the valid key, the cast's
``directory-key-read`` key whose ``x`` the row records as ``resolved``, through this SDK's
public resolver of the row's face, and compares the outcome.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clocks import Clock
from harness.corpus import GO_RESOLVERS_TESTDATA, cases, expected_outcome, load_json
from harness.origin import face_outcome

from fora_sdk.resolvers import WBA_DIRECTORY_MEDIA_TYPE

if TYPE_CHECKING:
    from harness.keys import Keys
    from harness.origin import Origin

_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "directory-key-read-vectors.json")


def test_directory_key_read_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


@pytest.mark.parametrize(("pointer", "row"), cases("directory-key-read", _CORPUS["vectors"]))
def test_a_resolver_decides_each_key_of_the_directory_on_its_own(
    pointer: str, row: dict[str, Any], origin: Origin, keys: Keys
) -> None:
    valid = keys("directory-key-read")
    assert valid.x == row["resolved"], pointer
    origin.directory(
        Answer.json(row["directory"], headers={"content-type": WBA_DIRECTORY_MEDIA_TYPE})
    )

    got, failure = face_outcome(row["face"], origin, Clock(), valid)
    assert got == expected_outcome(pointer, row["outcome"]), f"{pointer}: {failure!r}"
