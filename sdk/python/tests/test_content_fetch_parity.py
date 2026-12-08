"""Content-leg parity (Python side) — replay of the shared Go-oracle corpus.

Mirrors the sdk/ts sibling sdk/ts/tests/content-fetch.parity.test.ts and the Go leg
sdk/go/resolvers/content_fetch_corpus_test.go.

The delivery fetch is the one leg where the peer's own words are promoted over the SDK's
classification: an edge that refuses a bound GET answers a small JSON object, and the
token in it becomes the reason a caller branches on. Three things therefore have to agree
across the languages — which answers are a refusal, which tokens the SDK is willing to
repeat, and what a Content-Type reduces to — and none of them is obvious from reading one
side alone.

Go folds this leg into its own FetchError; Python and TypeScript fold it into the client's
CallError, so a caller branches on one failure type for every verb. The projection the
corpus records is the same either way, which is what makes the fold a spelling difference
rather than a divergence.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.corpus import ACCEPTED, GO_RESOLVERS_TESTDATA, load_json, outcome_of

from fora_sdk.client.errors import CallError, CallErrorKind

if TYPE_CHECKING:
    from harness.clients import ClientFactory
    from harness.faces import Face
    from harness.peers import Peer

_DOC = load_json(GO_RESOLVERS_TESTDATA / "content-fetch-vectors.json")
_VECTORS = _DOC["vectors"]
_URL_REFUSALS = _DOC["url_refusals"]
#: The path each answered vector is fetched from, on the peer that answers it.
_ASSET = "/asset"

#: The Go failure classes this leg produces, and the shared kind each is spelled as.
_FAILURE_KINDS = {
    "refused": CallErrorKind.REFUSED,
    "unreachable": CallErrorKind.UNREACHABLE,
    "too_large": CallErrorKind.TOO_LARGE,
    "not_signable": CallErrorKind.NOT_SIGNABLE,
    "malformed": CallErrorKind.MALFORMED,
}


def _answer(vector: dict[str, Any]) -> Answer:
    headers = {"content-type": vector["content_type"]} if vector["content_type"] else {}
    return Answer.bytes(vector["body"].encode(), vector["status"], headers)


def test_content_fetch_vector_set_nonempty() -> None:
    assert len(_VECTORS) > 0


@pytest.mark.parametrize("vector", _VECTORS, ids=[v["name"] for v in _VECTORS])
def test_fetch_returns_or_refuses_as_go_records(
    face: Face, peer: Peer, client: ClientFactory, vector: dict[str, Any]
) -> None:
    peer.answer(_answer(vector))
    if vector["outcome"] == ACCEPTED:
        assert vector["failure_class"] == ""
        assert vector["edge_reason"] == ""
        content = face.run(client(peer).fetch(peer.url_for(_ASSET)))
        assert content.body == vector["body"].encode()
        # The charset belongs to whoever decodes the bytes; the content carries the media
        # type alone, and a body with no usable header is labelled rather than sniffed.
        assert content.mime_type == vector["mime_type"]
        return

    with pytest.raises(CallError) as caught:
        face.run(client(peer).fetch(peer.url_for(_ASSET)))
    err = caught.value
    assert err.kind is _FAILURE_KINDS[vector["failure_class"]]
    # The empty token is the SDK declining to repeat what the publisher wrote.
    assert (err.reason or "") == vector["edge_reason"]
    assert outcome_of(False, err.reason_of()) == vector["outcome"]


def test_url_refusal_vector_set_nonempty() -> None:
    assert len(_URL_REFUSALS) > 0


# The other half of this leg: URLs declined before any dial, and which of them is the
# VALUE's own permanent fault rather than a dial that did not happen. The three languages
# each shipped a different answer here, in both directions — the rule is stated now rather
# than left to whichever URL parser the language happens to ship, and this is where it is
# held. The client is built over a peer, and nothing on these paths reaches it.
@pytest.mark.parametrize("vector", _URL_REFUSALS, ids=[v["name"] for v in _URL_REFUSALS])
def test_a_url_the_leg_will_not_dial_is_classified_the_way_the_oracle_classifies_it(
    face: Face, peer: Peer, client: ClientFactory, vector: dict[str, Any]
) -> None:
    with pytest.raises(CallError) as caught:
        face.run(client(peer).fetch(vector["url"]))
    err = caught.value
    assert err.kind is _FAILURE_KINDS[vector["failure_class"]]
    assert outcome_of(False, err.reason_of()) == vector["outcome"]
    # The refusal reaches a log, and a delivery URL's query is a live credential.
    assert vector["url"] not in str(err)
