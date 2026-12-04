"""The registration-requirements reader: what it reads from an Exchange's manifest and what
it refuses.

The client verbs that use it are in ``test_account.py``.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.origin import manifest
from harness.verbs import TERMS_DIGEST

from fora_sdk.resolvers import (
    ExchangeNotPermittedError,
    ManifestNotExchangeError,
    ManifestUnusableError,
    ManifestVersionRefusedError,
    WellKnownRequirementsReader,
)
from fora_sdk.wire import WellKnownManifestVersion

if TYPE_CHECKING:
    from harness.peers import Peer

_ENDPOINT = "https://exchange.test"


def _manifest_reader(peer: Peer, body: str) -> WellKnownRequirementsReader:
    """A reader of ``peer``'s manifest, which is ``body``."""
    peer.answer(Answer.bytes(body.encode(), headers={"content-type": "application/json"}))
    return WellKnownRequirementsReader(verify=peer.trust)


def _manifest(**extra: Any) -> str:
    return json.dumps(manifest(_ENDPOINT, **extra))


def test_reader_fetches_afresh_on_every_read(peer: Peer) -> None:
    reader = _manifest_reader(peer, _manifest(terms_digest=TERMS_DIGEST))
    assert reader.resolve_registration_requirements(peer.host).terms_digest == TERMS_DIGEST
    reader.resolve_registration_requirements(peer.host)
    assert len(peer.requests) == 2


def test_reader_refuses_a_manifest_that_is_not_an_exchange(peer: Peer) -> None:
    for body in (
        _manifest(role="ROLE_BROKER"),
        # A well-versioned document naming no role at all: the version gate passes, so
        # what refuses it is the role check and not something upstream of it.
        json.dumps({"ver": WellKnownManifestVersion, "endpoint": _ENDPOINT}),
    ):
        reader = _manifest_reader(peer, body)
        with pytest.raises(ManifestNotExchangeError):
            reader.resolve_registration_requirements(peer.host)


def test_reader_accepts_the_role_as_a_number(peer: Peer) -> None:
    """proto-JSON lets an enum travel as its number, so a manifest that spells the role
    that way is the same manifest. Go and TypeScript both pin this; Python did not, and
    deleting the numeric arm left the whole suite green."""
    reader = _manifest_reader(peer, _manifest(role=2))
    assert reader.resolve_registration_requirements(peer.host) is not None


@pytest.mark.parametrize(
    ("name", "body"),
    [
        ("absent", json.dumps(manifest(_ENDPOINT, ver=None))),
        ("unrecognised major", '{"ver":"2.0","role":"ROLE_EXCHANGE"}'),
        ("not MAJOR.MINOR", '{"ver":"v1","role":"ROLE_EXCHANGE"}'),
        ("not a string", '{"ver":1,"role":"ROLE_EXCHANGE"}'),
        ("a bare null document", "null"),
    ],
)
def test_reader_refuses_a_document_version_it_cannot_classify(
    peer: Peer, name: str, body: str
) -> None:
    """A document whose version this reader cannot classify is refused before any other
    member is read — the contract's rule for every consumer of this document, not only for
    the face that reads an endpoint out of it. The digest it would otherwise return is
    copied onto a field the request signature covers.

    The bare ``null`` row is here because the three languages used to disagree about it:
    Go reached "not an Exchange" and both ports raised a transport failure, so the same
    bytes were a final refusal in one language and a retry-forever in the other two."""
    reader = _manifest_reader(peer, body)
    with pytest.raises(ManifestUnusableError) as caught:
        reader.resolve_registration_requirements(peer.host)
    # The seams' vocabularies are disjoint, and this is where that is kept true: a caller
    # classifying against the ENDPOINT contract must not reach a registration verdict
    # through its sentinel.
    assert not isinstance(caught.value, ManifestVersionRefusedError), name


def test_reader_refuses_before_dialling(peer: Peer) -> None:
    reader = _manifest_reader(peer, _manifest())
    with pytest.raises(ValueError):
        reader.resolve_registration_requirements(f"{peer.host}/path")
    assert peer.requests == []

    blocked = WellKnownRequirementsReader(allow=lambda _d: False, verify=peer.trust)
    with pytest.raises(ExchangeNotPermittedError):
        blocked.resolve_registration_requirements(peer.host)
    # The allow overlay must run before the fetch.
    assert peer.requests == []


def test_reader_measures_the_schema_over_the_served_bytes(peer: Peer) -> None:
    """The cap is defined over the bytes AS SERVED. A schema padded past it on the wire
    that would minify under it must be refused here exactly as the Exchange refuses it,
    or a client pre-checks against a schema nobody enforces."""
    padded = '{"type":"object",' + " " * 20_000 + '"title":"x"}'
    body = (
        '{"ver":"' + WellKnownManifestVersion + '","role":"ROLE_EXCHANGE",'
        '"account_registration":{"data_schema":' + padded + "}}"
    )
    reader = _manifest_reader(peer, body)
    got = reader.resolve_registration_requirements(peer.host)
    assert got.verdict == "too_large"
    assert got.schema is None
