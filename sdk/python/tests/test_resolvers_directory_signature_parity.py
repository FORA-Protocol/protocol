"""Replays directory-signature-vectors.json: whether a resolver hands out the key a
directory lists when the directory's response carries no response signature
(``unsigned``); one signed by the listed key for a window that ended an hour before the
resolver's clock (``stale_signature``); one signed by the listed key for another
authority, so it does not verify (``invalid_signature``); or when the directory lists a
second key, which signed the response, and the key resolved did not
(``signed_by_other_key``).

A verifier does not check a directory's response signature, so each row resolves. Each
row drives this SDK's public resolver of the row's face against a peer that serves the
directory, and compares the outcome. Before it resolves, it checks with
``verify_directory_response`` that the served response carries the fault the row names, so
a harness that stopped signing, or signed for the authority it serves under, fails the row.
"""

from __future__ import annotations

from dataclasses import dataclass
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
from harness.origin import face_outcome, wba_directory, wba_jwk

from fora_sdk import RefusalError, verify_directory_response
from fora_sdk.resolvers import WBA_DIRECTORY_MEDIA_TYPE

if TYPE_CHECKING:
    from datetime import datetime

    from harness.keys import KeyPair, Keys
    from harness.origin import Origin
    from harness.refusals import RefusedMatcher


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


@dataclass(frozen=True)
class _Served:
    """A directory a row serves under ``authority``: the listed key that signs its response
    (``signer``), the key a resolver must hand out (``resolved``), the keys it lists, and the
    response."""

    signer: KeyPair
    resolved: KeyPair
    listed: list[bytes]
    authority: str
    headers: dict[str, str]
    body: bytes

    def signed_by(self, authority: str, at: datetime) -> set[str]:
        """The thumbprints of the listed keys whose response signature verifies for
        ``authority`` at ``at``, as ``verify_directory_response`` judges it."""
        return verify_directory_response(
            authority, self.headers, self.body, self.listed, int(at.timestamp())
        )


def _serve(response: str, origin: Origin, keys: Keys) -> _Served:
    """Serve the directory ``response`` names, under the origin's authority."""
    signer = keys("directory-signature")
    resolved, authority, window = signer, origin.host, None
    if response == "stale_signature":
        window = _STALE
    elif response == "invalid_signature":
        authority = _OTHER_AUTHORITY
    elif response == "signed_by_other_key":
        # The key resolved signs nothing and is listed first, so the offer face, which
        # takes the first active key, resolves it too.
        resolved = keys.unsigned("directory-signature")
    elif response != "unsigned":
        pytest.fail(f"response {response!r} is none the corpus defines")
    listed = [signer] if resolved is signer else [resolved, signer]
    body = Answer.json(wba_directory([_active(k) for k in listed])).body
    signature = {} if response == "unsigned" else sign_listed_directory(authority, body, window)
    headers = {"content-type": WBA_DIRECTORY_MEDIA_TYPE, **signature}
    origin.directory(Answer.bytes(body, headers=headers))
    return _Served(signer, resolved, [k.public for k in listed], origin.host, headers, body)


def _require_fault(response: str, served: _Served, refused: RefusedMatcher) -> None:
    """Fail unless the served response carries the fault ``response`` names, at the row's
    clock: no response signature at all; a signature by the signer that verifies only at an
    instant inside its window, which ended before the clock; one by the signer that
    verifies only for another authority; or one by the signer and none by the key
    resolved."""
    by_key, here = served.signer.thumbprint, served.authority
    if response == "unsigned":
        with refused("unsigned", error=RefusalError):
            served.signed_by(here, ANCHOR)
    elif response == "stale_signature":
        assert served.signed_by(here, ANCHOR) == set()
        assert served.signed_by(here, ANCHOR - 1.5 * HOUR) == {by_key}
    elif response == "invalid_signature":
        assert served.signed_by(here, ANCHOR) == set()
        assert served.signed_by(_OTHER_AUTHORITY, ANCHOR) == {by_key}
    else:
        assert served.resolved.thumbprint != by_key
        assert served.signed_by(here, ANCHOR) == {by_key}


@pytest.mark.parametrize(("pointer", "row"), cases("directory-signature", _CORPUS["vectors"]))
def test_a_resolver_hands_out_the_key_whatever_the_response_signature(
    pointer: str, row: dict[str, Any], origin: Origin, keys: Keys, refused: RefusedMatcher
) -> None:
    served = _serve(row["response"], origin, keys)
    _require_fault(row["response"], served, refused)

    got, failure = face_outcome(row["face"], origin, Clock(), served.resolved)
    assert got == expected_outcome(pointer, row["outcome"]), f"{pointer}: {failure!r}"
