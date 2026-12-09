"""Replays directory-signature-vectors.json: whether a resolver hands out the key a
directory lists when the directory's response carries no response signature
(``unsigned``); one signed by the listed key for a window that ended an hour before the
resolver's clock (``stale_signature``); one signed by the listed key for another
authority, so it does not verify (``invalid_signature``); or when the directory lists a
second key, which signed the response, and the key resolved did not
(``signed_by_other_key``).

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
from harness.keys import sign_listed_directory
from harness.origin import wba_directory, wba_jwk
from harness.replay import face_outcome

from fora_sdk.resolvers import WBA_DIRECTORY_MEDIA_TYPE

if TYPE_CHECKING:
    from harness.keys import KeyPair, Keys
    from harness.origin import Origin


_CORPUS = load_json(GO_RESOLVERS_TESTDATA / "directory-signature-vectors.json")

#: The window of a stale response signature, in unix seconds: it ended an hour before
#: the resolver's clock.
_STALE = (int((ANCHOR - 2 * HOUR).timestamp()), int((ANCHOR - HOUR).timestamp()))

#: The authority an invalid response signature is made for: not the one it is served under.
_OTHER_AUTHORITY = "elsewhere.example"


def test_directory_signature_corpus_nonempty() -> None:
    assert len(_CORPUS["vectors"]) > 0


def _active(key: KeyPair) -> dict[str, Any]:
    return wba_jwk(key.x, ANCHOR - HOUR, ANCHOR + HOUR)


def _serve(response: str, origin: Origin, keys: Keys) -> KeyPair:
    """Serve the directory ``response`` names and return the key a resolver must hand out."""
    key = keys("directory-signature")
    directory = wba_directory([_active(key)])
    if response == "unsigned":
        origin.directory(Answer.json(directory, headers={"content-type": WBA_DIRECTORY_MEDIA_TYPE}))
    elif response == "stale_signature":
        origin.directory(directory, window=_STALE)
    elif response == "invalid_signature":
        body = Answer.json(directory).body
        headers = sign_listed_directory(_OTHER_AUTHORITY, body)
        origin.directory(
            Answer.bytes(body, headers={"content-type": WBA_DIRECTORY_MEDIA_TYPE, **headers})
        )
    elif response == "signed_by_other_key":
        # The key resolved signs nothing and is listed first, so the offer face, which
        # takes the first active key, resolves it too.
        unsigned = keys.unsigned("directory-signature")
        origin.directory(wba_directory([_active(unsigned), _active(key)]))
        return unsigned
    else:
        pytest.fail(f"response {response!r} is none the corpus defines")
    return key


@pytest.mark.parametrize(("pointer", "row"), cases("directory-signature", _CORPUS["vectors"]))
def test_a_resolver_hands_out_the_key_whatever_the_response_signature(
    pointer: str, row: dict[str, Any], origin: Origin, keys: Keys
) -> None:
    key = _serve(row["response"], origin, keys)

    got, failure = face_outcome(row["face"], origin, Clock().now, key)
    assert got == expected_outcome(pointer, row["outcome"]), f"{pointer}: {failure!r}"
