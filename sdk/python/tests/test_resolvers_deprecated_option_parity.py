"""Replays deprecated-option-vectors.json: what each value of the deprecated ``scheme``
and ``port`` arguments is accepted or refused with.

The Go oracle (``sdk/go/resolvers/gen_deprecated_option_vectors_test.go``) emits every row
by driving its own face through a recording client. This replay drives the same face
through this SDK's public API with the client a user supplies, which routes every host a
row names to the peer (``own_client(peer, anywhere=True)``). It compares the token
:func:`fora_sdk.refusal_reason` reads from the face's error with the row's outcome, the
URL the face requested, as the peer records it (its host and port are the request's own),
with ``dials``, and, for the two client rows, the
:class:`~fora_sdk.client.errors.CallError` kind with ``call_kind``.

The offer-directory fetch contains every failure of a fetch as ``None``, but refuses a
deprecated argument when it is built, so its refused rows are compared by token too.

A refused argument dials nothing and runs no guard check, so its refusal is a plain
:class:`~fora_sdk.RefusalError`, as in Go and TypeScript, and no
:class:`~fora_sdk.resolvers.SsrfError` is in its cause chain.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import httpx
import pytest
from harness.corpus import ACCEPTED, GO_RESOLVERS_TESTDATA, load_json, refusal_outcome
from harness.origin import caused_by
from harness.trust_legs import HOST_FACES

from fora_sdk import sync as blocking
from fora_sdk.client import ClientConfig
from fora_sdk.client.errors import CallError
from fora_sdk.resolvers import SsrfError, WellKnownEndpointResolver, WellKnownRequirementsReader

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.clients import ClientFactory
    from harness.peers import Peer

_VECTORS = load_json(GO_RESOLVERS_TESTDATA / "deprecated-option-vectors.json")["vectors"]
_HOME = "https://home.example"
_NOT_FOUND = "refused:document_not_found"


def _options(vector: dict[str, Any], http: Any) -> dict[str, Any]:
    """The arguments the row sets: the recording client, its deprecated option, and its
    allow overlay, where "none" rejects every host and an empty allow sets none."""
    options: dict[str, Any] = {"http": http, vector["option"]: vector["value"]}
    if vector["allow"] == "none":
        options["allow"] = lambda _host: False
    return options


def _report_usage(vector: dict[str, Any], http: Any, peer: Peer) -> object:
    resolver = WellKnownEndpointResolver(**_options(vector, http))
    config = ClientConfig(base_url=_HOME, endpoint_resolver=resolver)
    with blocking.Client(config, verify=peer.trust) as client:
        return client.report_usage({"exchange": vector["target"]})


def _register(vector: dict[str, Any], http: Any, peer: Peer) -> object:
    reader = WellKnownRequirementsReader(**_options(vector, http))
    config = ClientConfig(base_url=_HOME, registration_requirements=reader)
    with blocking.Client(config, verify=peer.trust) as client:
        return client.register({"exchange": vector["target"]})


# The two client rows drive the well-known faces through the client; every other row
# names a host face of the harness.
_CLIENT_FACES: dict[str, Callable[[dict[str, Any], Any, Peer], object]] = {
    "client_report_usage": _report_usage,
    "client_register": _register,
}


def _call(vector: dict[str, Any], http: Any, peer: Peer) -> object:
    face = vector["face"]
    if face in _CLIENT_FACES:
        return _CLIENT_FACES[face](vector, http, peer)
    return HOST_FACES[face](vector["target"], **_options(vector, http))


def _run(
    vector: dict[str, Any], peer: Peer, own_client: ClientFactory
) -> tuple[BaseException | None, list[str]]:
    """The exception the face raised (or None), and the URL of each request the peer got."""
    try:
        _call(vector, own_client(peer, anywhere=True), peer)
    except Exception as exc:  # the refusal is compared, not handled
        return exc, [request.url for request in peer.requests]
    return None, [request.url for request in peer.requests]


@pytest.mark.parametrize(
    "vector", _VECTORS, ids=[f"deprecated-option#{v['name']}" for v in _VECTORS]
)
# Every row passes its deprecated argument, so every call warns.
@pytest.mark.filterwarnings(r"ignore:.*\((scheme|port)=\.\.\.\) is deprecated:DeprecationWarning")
def test_deprecated_option_matches_the_oracle(
    vector: dict[str, Any], peer: Peer, own_client: ClientFactory
) -> None:
    exc, dialled = _run(vector, peer, own_client)
    # Read through httpx.URL, which drops a default port as the request's Host field
    # already has, so https://exchange.example:443/ names the URL the face requested.
    want_dials = [str(httpx.URL(vector["dials"]))] if vector["dials"] else []
    assert dialled == want_dials, f"dialled {dialled}, want {want_dials} (error: {exc!r})"
    # A plaintext request would reach the TLS peer and leave no record, only a connection.
    assert peer.connections == len(want_dials), f"connections (error: {exc!r})"
    # An accepted row dials the peer, whose default answer to a document read is a 404:
    # that answer is the peer's, after the argument was accepted, not a refusal of it.
    outcome = refusal_outcome(exc)
    if vector["outcome"] == ACCEPTED and want_dials and outcome == _NOT_FOUND:
        outcome = ACCEPTED
    assert outcome == vector["outcome"], f"error: {exc!r}"
    assert caused_by(exc, SsrfError) is None, f"error: {exc!r}"
    if vector["call_kind"]:
        assert isinstance(exc, CallError)
        assert exc.kind.value == vector["call_kind"]
