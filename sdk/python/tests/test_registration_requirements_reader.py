"""The registration-requirements reader: what it reads from an Exchange's manifest and what
it refuses.

The client verbs that use it are in ``test_account.py``.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from fora_sdk.resolvers import (
    ExchangeNotPermittedError,
    ManifestNotExchangeError,
    ManifestUnusableError,
    ManifestVersionRefusedError,
    WellKnownRequirementsReader,
)
from fora_sdk.wire import WellKnownManifestVersion

_ENDPOINT = "https://exchange.test"
_DIGEST = "sha256:" + "ab" * 32


def _manifest_reader(body: str) -> tuple[WellKnownRequirementsReader, list[int]]:
    hits = [0]

    def respond(_request: httpx.Request) -> httpx.Response:
        hits[0] += 1
        return httpx.Response(
            200, content=body.encode(), headers={"content-type": "application/json"}
        )

    http = httpx.Client(transport=httpx.MockTransport(respond))
    return WellKnownRequirementsReader(scheme="http", http=http), hits


def _manifest(**extra: Any) -> str:
    doc: dict[str, Any] = {
        "ver": WellKnownManifestVersion,
        "role": "ROLE_EXCHANGE",
        "endpoint": _ENDPOINT,
    }
    doc.update(extra)
    return json.dumps(doc)


def test_reader_fetches_afresh_on_every_read() -> None:
    reader, hits = _manifest_reader(_manifest(terms_digest=_DIGEST))
    assert reader.resolve_registration_requirements("exchange.test").terms_digest == _DIGEST
    reader.resolve_registration_requirements("exchange.test")
    assert hits[0] == 2


def test_reader_refuses_a_manifest_that_is_not_an_exchange() -> None:
    for body in (
        _manifest(role="ROLE_BROKER"),
        # A well-versioned document naming no role at all: the version gate passes, so
        # what refuses it is the role check and not something upstream of it.
        json.dumps({"ver": WellKnownManifestVersion, "endpoint": _ENDPOINT}),
    ):
        reader, _ = _manifest_reader(body)
        with pytest.raises(ManifestNotExchangeError):
            reader.resolve_registration_requirements("exchange.test")


def test_reader_accepts_the_role_as_a_number() -> None:
    """proto-JSON lets an enum travel as its number, so a manifest that spells the role
    that way is the same manifest. Go and TypeScript both pin this; Python did not, and
    deleting the numeric arm left the whole suite green."""
    reader, _ = _manifest_reader(_manifest(role=2))
    assert reader.resolve_registration_requirements("exchange.test") is not None


@pytest.mark.parametrize(
    ("name", "body"),
    [
        ("absent", '{"role":"ROLE_EXCHANGE","endpoint":"https://exchange.test"}'),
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
        reader.resolve_registration_requirements("exchange.test")
    # The seams' vocabularies are disjoint, and this is where that is kept true: a caller
    # classifying against the ENDPOINT contract must not reach a registration verdict
    # through its sentinel.
    assert not isinstance(caught.value, ManifestVersionRefusedError), name


def test_reader_refuses_before_dialling() -> None:
    reader, hits = _manifest_reader(_manifest())
    with pytest.raises(ValueError):
        reader.resolve_registration_requirements("exchange.test/path")
    assert hits[0] == 0

    def respond(_request: httpx.Request) -> httpx.Response:  # pragma: no cover - never called
        raise AssertionError("the allow overlay must run before the fetch")

    blocked = WellKnownRequirementsReader(
        scheme="http",
        http=httpx.Client(transport=httpx.MockTransport(respond)),
        allow=lambda _d: False,
    )
    with pytest.raises(ExchangeNotPermittedError):
        blocked.resolve_registration_requirements("exchange.test")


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
    got = reader.resolve_registration_requirements("exchange.test")
    assert got.verdict == "too_large"
    assert got.schema is None
