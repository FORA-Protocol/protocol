"""The registration-requirements reader: what it reads from an Exchange's manifest and what
it refuses.

The client verbs that use it are in ``test_account.py``.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from harness.client import (
    EXCHANGE_HOST,
    EXCHANGE_URL,
    EXCHANGE_WITH_PATH,
    Recorder,
    manifest_answer,
)
from harness.origin import manifest_json
from harness.verbs import TERMS_DIGEST

from fora_sdk.resolvers import (
    ExchangeNotPermittedError,
    ManifestNotExchangeError,
    ManifestUnusableError,
    ManifestVersionRefusedError,
    WellKnownRequirementsReader,
)
from fora_sdk.wire import WellKnownManifestVersion


def _manifest_reader(body: str) -> tuple[WellKnownRequirementsReader, Recorder]:
    rec = manifest_answer(body)
    return WellKnownRequirementsReader(scheme="http", http=rec.sync()), rec


def _manifest(**extra: Any) -> str:
    return manifest_json(EXCHANGE_URL, **extra)


def test_reader_fetches_afresh_on_every_read() -> None:
    reader, rec = _manifest_reader(_manifest(terms_digest=TERMS_DIGEST))
    assert reader.resolve_registration_requirements(EXCHANGE_HOST).terms_digest == TERMS_DIGEST
    reader.resolve_registration_requirements(EXCHANGE_HOST)
    assert len(rec.seen) == 2


def test_reader_refuses_a_manifest_that_is_not_an_exchange() -> None:
    for body in (
        _manifest(role="ROLE_BROKER"),
        # A well-versioned document naming no role at all: the version gate passes, so
        # what refuses it is the role check and not something upstream of it.
        json.dumps({"ver": WellKnownManifestVersion, "endpoint": EXCHANGE_URL}),
    ):
        reader, _ = _manifest_reader(body)
        with pytest.raises(ManifestNotExchangeError):
            reader.resolve_registration_requirements(EXCHANGE_HOST)


def test_reader_accepts_the_role_as_a_number() -> None:
    """proto-JSON lets an enum travel as its number, so a manifest that spells the role
    that way is the same manifest. Go and TypeScript both pin this; Python did not, and
    deleting the numeric arm left the whole suite green."""
    reader, _ = _manifest_reader(_manifest(role=2))
    assert reader.resolve_registration_requirements(EXCHANGE_HOST) is not None


@pytest.mark.parametrize(
    ("name", "body"),
    [
        ("absent", manifest_json(EXCHANGE_URL, ver=None)),
        ("unrecognised major", '{"ver":"2.0","role":"ROLE_EXCHANGE"}'),
        ("not MAJOR.MINOR", '{"ver":"v1","role":"ROLE_EXCHANGE"}'),
        ("not a string", '{"ver":1,"role":"ROLE_EXCHANGE"}'),
        ("a bare null document", "null"),
    ],
)
def test_reader_refuses_a_document_version_it_cannot_classify(name: str, body: str) -> None:
    """A document whose version this reader cannot classify is refused before any other
    member is read — the contract's rule for every consumer of this document, not only for
    the face that reads an endpoint out of it. The digest it would otherwise return is
    copied onto a field the request signature covers.

    The bare ``null`` row is here because the three languages used to disagree about it:
    Go reached "not an Exchange" and both ports raised a transport failure, so the same
    bytes were a final refusal in one language and a retry-forever in the other two."""
    reader, _ = _manifest_reader(body)
    with pytest.raises(ManifestUnusableError) as caught:
        reader.resolve_registration_requirements(EXCHANGE_HOST)
    # The seams' vocabularies are disjoint, and this is where that is kept true: a caller
    # classifying against the ENDPOINT contract must not reach a registration verdict
    # through its sentinel.
    assert not isinstance(caught.value, ManifestVersionRefusedError), name


def test_reader_refuses_before_dialling() -> None:
    reader, rec = _manifest_reader(_manifest())
    with pytest.raises(ValueError):
        reader.resolve_registration_requirements(EXCHANGE_WITH_PATH)
    assert rec.seen == []

    blocked_rec = manifest_answer(_manifest())
    blocked = WellKnownRequirementsReader(
        scheme="http", http=blocked_rec.sync(), allow=lambda _d: False
    )
    with pytest.raises(ExchangeNotPermittedError):
        blocked.resolve_registration_requirements(EXCHANGE_HOST)
    assert blocked_rec.seen == [], "the allow overlay must run before the fetch"


def test_reader_measures_the_schema_over_the_served_bytes() -> None:
    """The cap is defined over the bytes AS SERVED. A schema padded past it on the wire
    that would minify under it must be refused here exactly as the Exchange refuses it,
    or a client pre-checks against a schema nobody enforces."""
    padded = '{"type":"object",' + " " * 20_000 + '"title":"x"}'
    body = (
        '{"ver":"' + WellKnownManifestVersion + '","role":"ROLE_EXCHANGE",'
        '"account_registration":{"data_schema":' + padded + "}}"
    )
    reader, _ = _manifest_reader(body)
    got = reader.resolve_registration_requirements(EXCHANGE_HOST)
    assert got.verdict == "too_large"
    assert got.schema is None
