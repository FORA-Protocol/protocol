"""Replay of the shared manifest-version corpus, driven two ways.

The pure rule (``manifest_version_refusal``) is replayed row by row against the
Go emitter's verdicts. Then the same rows are driven through the REAL endpoint
resolver against a mock manifest server, so the test proves the resolver applies
the rule before it reads the endpoint — a refused document's endpoint is a
perfectly usable one, so the refusal can only be the version gate.

``present`` is its own column because an absent member is not a string: the
resolver reads ``doc.get("ver")`` and gets ``None``, which is the path the
``absent`` row must exercise. Pinned to manifest-version-vectors.json.
"""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any

import pytest
from harness.corpus import ACCEPTED, GO_TESTDATA, load_json, refusal_outcome
from harness.origin import manifest

from fora_sdk.resolvers import ManifestVersionRefusedError, WellKnownEndpointResolver
from fora_sdk.wire import WellKnownManifestVersion, manifest_version_refusal

if TYPE_CHECKING:
    from harness.clients import ClientFactory
    from harness.origin import Origin

_VECTORS = load_json(GO_TESTDATA / "manifest-version-vectors.json")["manifest_version"]
_ACCEPTED = [v for v in _VECTORS if v["outcome"] == ACCEPTED]
_REFUSED = [v for v in _VECTORS if v["outcome"] != ACCEPTED]
_ABSENT = [v for v in _VECTORS if not v["present"]]


def _endpoint(origin: Origin) -> str:
    """An endpoint the manifest may advertise: on the host that serves it."""
    return f"{origin.url}/fora.v1.ExchangeService"


def _ver_of(vector: dict[str, Any]) -> str | None:
    """The value the resolver sees: the string when present, None when absent."""
    if not vector["present"]:
        return None
    ver = vector["ver"]
    assert isinstance(ver, str)
    return ver


def _serving(vector: dict[str, Any], origin: Origin) -> None:
    """Make the origin answer with the vector's ver and a usable endpoint."""
    origin.manifest(manifest(_endpoint(origin), ver=_ver_of(vector)))


def _resolver(origin: Origin, own_client: ClientFactory) -> WellKnownEndpointResolver:
    return WellKnownEndpointResolver(http=own_client(origin), ttl=timedelta(hours=1))


def test_corpus_partitions_are_nonempty() -> None:
    assert len(_ACCEPTED) > 0
    assert len(_REFUSED) > 0
    assert len(_ABSENT) > 0


def test_the_current_constant_is_in_the_accepted_partition() -> None:
    assert any(v["ver"] == WellKnownManifestVersion and v["present"] for v in _ACCEPTED)


@pytest.mark.parametrize("vector", _VECTORS, ids=[v["name"] for v in _VECTORS])
def test_pure_rule_matches_go_oracle(vector: dict[str, Any]) -> None:
    refusal = manifest_version_refusal(_ver_of(vector))
    assert refusal_outcome(refusal) == vector["outcome"], refusal


@pytest.mark.parametrize("vector", _ACCEPTED, ids=[v["name"] for v in _ACCEPTED])
def test_resolver_accepts_and_reads_the_endpoint(
    vector: dict[str, Any], origin: Origin, own_client: ClientFactory
) -> None:
    _serving(vector, origin)
    assert _resolver(origin, own_client).resolve_endpoint(origin.host) == _endpoint(origin)


@pytest.mark.parametrize("vector", _REFUSED, ids=[v["name"] for v in _REFUSED])
def test_resolver_refuses_with_the_version_verdict(
    vector: dict[str, Any], origin: Origin, own_client: ClientFactory
) -> None:
    # A refused document's endpoint is usable, so the refusal can only be the
    # version gate — and ManifestVersionRefusedError is its own class, not a
    # subclass of any other verdict. The refusal it is raised from carries the token.
    _serving(vector, origin)
    with pytest.raises(ManifestVersionRefusedError) as caught:
        _resolver(origin, own_client).resolve_endpoint(origin.host)
    assert refusal_outcome(caught.value) == vector["outcome"]


def test_version_gate_precedes_the_endpoint_gate(origin: Origin, own_client: ClientFactory) -> None:
    """A wrong-version manifest that ALSO advertises nothing reports the version."""
    origin.manifest(manifest(None, ver="2.0"))

    r = _resolver(origin, own_client)
    with pytest.raises(ManifestVersionRefusedError):
        r.resolve_endpoint(origin.host)


def test_a_refusal_is_not_cached(origin: Origin, own_client: ClientFactory) -> None:
    """Once the origin serves an acceptable document the next resolve succeeds."""
    endpoint = _endpoint(origin)
    origin.manifest(manifest(endpoint, ver="2.0"))

    r = _resolver(origin, own_client)
    with pytest.raises(ManifestVersionRefusedError):
        r.resolve_endpoint(origin.host)
    origin.manifest(manifest(endpoint))
    assert r.resolve_endpoint(origin.host) == endpoint
    assert len(origin.requests) == 2
