"""Document-read parity (Python side) — replay of the shared Go-oracle corpus.

Mirrors the sdk/ts sibling sdk/ts/tests/document-fetch.parity.test.ts and the Go leg
sdk/go/resolvers/document_fetch_corpus_test.go.

Every document read ends in one decision about the status it was answered with, made in
the one GET every read shares: a 200 is read, a 404 is a missing document on every read,
any 3xx is a refused redirect on a read that follows no redirect, and anything else is an
unavailable document. The corpus records that decision for each status. A
``key_directory`` or ``document`` row is replayed through ``fetch_document``, with the
read refusing redirects for a key directory and following them otherwise. A ``manifest``
or ``revocation_list`` row is replayed through the public reader of that document,
``read_manifest`` or ``read_revocation_list``: profile 1.1 reads both with no redirect, and
a row that answers with a redirect points it at the same document on the same origin, so
a reader that follows it reads the document.

Each failure is also checked for what every vector shares: it is a
``DirectoryUnavailableError`` and never an ``UnknownKeyError``, and it never carries the
Location the server chose.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clocks import ANCHOR
from harness.corpus import (
    ACCEPTED,
    GO_RESOLVERS_TESTDATA,
    cases,
    expected_outcome,
    load_json,
    outcome_of,
)
from harness.origin import REVOCATION_PATH, manifest, revocations

from fora_sdk import refusal_reason
from fora_sdk.resolvers import read_manifest, read_revocation_list
from fora_sdk.resolvers._fetch import fetch_document
from fora_sdk.resolvers.errors import DirectoryUnavailableError, UnknownKeyError
from fora_sdk.wire import WellKnownPath

if TYPE_CHECKING:
    from harness.clients import ClientFactory
    from harness.peers import Peer


_DOC = load_json(GO_RESOLVERS_TESTDATA / "document-fetch-vectors.json")
_VECTORS: list[dict[str, Any]] = _DOC["vectors"]
_PATH = "/.well-known/http-message-signatures-directory"

#: Where a manifest or revocation-list row's redirect points: the peer serves the same
#: document there.
_MOVED = "/moved"


def _answer(vector: dict[str, Any]) -> Answer:
    headers = {"location": vector["location"]} if vector["location"] else {}
    return Answer.bytes(status=vector["status"], headers=headers)


def _serve(vector: dict[str, Any], peer: Peer, path: str, document: dict[str, Any]) -> None:
    """A manifest or revocation_list row's arrangement: ``document`` at ``path`` for a 200,
    else the row's answer at ``path`` and ``document`` where its redirect points."""
    if vector["status"] == 200:
        peer.route(path, Answer.json(document))
        return
    peer.route(path, _answer(vector))
    peer.route(_MOVED, Answer.json(document))


def _read(
    vector: dict[str, Any], peer: Peer, own_client: ClientFactory
) -> DirectoryUnavailableError | None:
    read = vector["read"]
    try:
        if read in {"key_directory", "document"}:
            peer.answer(_answer(vector))
            fetch_document(
                own_client(peer), peer.url_for(_PATH), follow_redirects=read == "document"
            )
        elif read == "manifest":
            _serve(vector, peer, WellKnownPath, manifest())
            read_manifest(peer.host, verify=peer.trust)
        elif read == "revocation_list":
            _serve(vector, peer, REVOCATION_PATH, revocations(ANCHOR, []))
            read_revocation_list(peer.url_for(REVOCATION_PATH), verify=peer.trust)
        else:
            pytest.fail(f"read {read!r} is none the corpus defines")
    except DirectoryUnavailableError as exc:
        return exc
    return None


@pytest.mark.parametrize(("pointer", "vector"), cases("document-fetch", _VECTORS))
def test_document_fetch_vector(
    pointer: str, vector: dict[str, Any], peer: Peer, own_client: ClientFactory
) -> None:
    failure = _read(vector, peer, own_client)
    got = outcome_of(failure is None, refusal_reason(failure))
    assert got == expected_outcome(pointer, vector["outcome"]), f"{pointer}: {failure!r}"
    if failure is None:
        return
    assert not isinstance(failure, UnknownKeyError)
    if vector["location"]:
        assert vector["location"] not in str(failure), "the failure carries the Location"


def test_the_corpus_has_a_control_for_each_read() -> None:
    reads = {v["read"] for v in _VECTORS if v["outcome"] == ACCEPTED}
    assert reads == {"key_directory", "document", "manifest", "revocation_list"}, reads
