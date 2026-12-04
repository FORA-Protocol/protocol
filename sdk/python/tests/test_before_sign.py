"""The pre-signing hook: ``ClientConfig.before_sign``.

A caller that needs to send a request the SDK would not build on its own (a test harness
probing how a server refuses a malformed message is the motivating case) gets ONE
supported seam: a callable that receives the stamped, validated request as an
``httpx.Request`` just before it is signed, and returns the request to sign instead. The
SDK still serializes once, signs exactly the bytes it sends and decodes the reply with its
own decoder, so the hook cannot become a way around signing or decoding.

Every case runs the real client, on both faces, against a peer that verifies the RFC 9421
signature with the SDK's own server-side verifier. That is what proves the signature
covers the PATCHED bytes rather than the ones the SDK first rendered.

The refusals are local and nothing is sent for any of them: a hook that raises, a hook
that moves the request to another method or URL (the address checks already ran against
the planned URL), and a hook that sets a header the signer itself emits.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from harness.answers import Answer, Request
from harness.clients import ClientFactory, discover_query
from harness.corpus import GO_CONNECT_TESTDATA, load_json, row_named
from harness.exchange import offer_verifier, signed_offer
from harness.replay import assert_recorded_reason
from harness.verbs import sample_push, verb_answer

from fora_sdk.client import CallError, CallErrorKind
from fora_sdk.httpsig import content_digest
from fora_sdk.wire import ProtocolVersion

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.agent import Agent
    from harness.faces import Face
    from harness.peers import Peer

_PUSH_PATH = "/fora.v1.CatalogService/PushResources"
_DISCOVER_PATH = "/fora.v1.ExchangeService/DiscoverResources"
_REQUEST_ID = "req-before-sign-1"

#: The five header names the request signer emits. A hook may not set any of them, in
#: any letter case: the signer owns them, and a value the hook set would either be
#: overwritten silently or contradict the signature.
_SIGNER_HEADERS = [
    "Signature",
    "signature-input",
    "Content-Digest",
    "Signature-Agent",
    "AUTHORIZATION",
]

_CATALOG_REJECTION = row_named(
    load_json(GO_CONNECT_TESTDATA / "connect-error-vectors.json")["vectors"], "catalog_rejection"
)


def _hooked(hook: Any, **overrides: Any) -> dict[str, Any]:
    return {"before_sign": hook, "request_id": lambda: _REQUEST_ID, **overrides}


def _verifying(peer: Peer, agent: Agent, answer: Answer | None = None) -> None:
    """Make ``peer`` verify every request's signature and answer ``answer``, by default
    ``verb_answer()``."""
    peer.verify_with(agent.resolver())
    peer.answer(answer if answer is not None else Answer.json(verb_answer()))


def _rebuilt(request: httpx.Request, **changes: Any) -> httpx.Request:
    """The request a hook returns: the one it was handed, with ``changes`` applied.

    Built from the received headers verbatim, Content-Length included, which is what a
    caller rebuilding a request naturally does. A patched body therefore arrives here
    carrying the ORIGINAL length, and the SDK has to drop it.
    """
    return httpx.Request(
        changes.get("method", request.method),
        changes.get("url", request.url),
        headers=changes.get("headers", request.headers),
        content=changes.get("content", request.content),
    )


def _baseline_body(
    face: Face, client: ClientFactory, peers: Callable[..., Peer], agent: Agent
) -> bytes:
    """The body the SDK sends for :func:`_push` with no hook installed, as a second peer
    receives it."""
    other = peers("peer")
    _verifying(other, agent)
    face.run(
        client(other, role="catalog", request_id=lambda: _REQUEST_ID).push_resources(sample_push())
    )
    return other.only().body


# ---------------------------------------------------------------------------
# What the hook is handed, and what is signed afterwards
# ---------------------------------------------------------------------------


def test_the_hook_receives_the_stamped_request_before_any_signature(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent, peers: Callable[..., Peer]
) -> None:
    handed: list[httpx.Request] = []

    def hook(request: httpx.Request) -> httpx.Request:
        handed.append(request)
        return request

    _verifying(peer, agent)
    face.run(client(peer, role="catalog", **_hooked(hook)).push_resources(sample_push()))

    assert len(handed) == 1
    seen = handed[0]
    assert seen.method == "POST"
    assert seen.url == httpx.URL(peer.url_for(_PUSH_PATH))
    # Serialized once, envelope already stamped: the hook sees the exact bytes the SDK
    # would have sent without it.
    assert seen.content == _baseline_body(face, client, peers, agent)
    assert json.loads(seen.content)["ver"] == "1.0"
    assert seen.headers["content-type"] == "application/json"
    assert seen.headers["connect-protocol-version"] == "1"
    assert seen.headers["x-request-id"] == _REQUEST_ID
    # Called BEFORE signing, so none of the signer's headers exist yet.
    present = {name.lower() for name in seen.headers}
    assert present.isdisjoint({name.lower() for name in _SIGNER_HEADERS})


def test_a_hook_returning_its_argument_sends_the_unaltered_request(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent, peers: Callable[..., Peer]
) -> None:
    _verifying(peer, agent)
    face.run(
        client(peer, role="catalog", **_hooked(lambda request: request)).push_resources(
            sample_push()
        )
    )

    got = peer.only()
    assert got.verdict is not None
    assert got.verdict.valid
    assert got.body == _baseline_body(face, client, peers, agent)


def test_a_patched_body_is_signed_over_the_patched_bytes_with_its_own_length(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    patched_message = sample_push()
    patched_message["entries"][0]["title"] = "added after validation"
    patched = json.dumps(patched_message, separators=(",", ":")).encode()

    def hook(request: httpx.Request) -> httpx.Request:
        return _rebuilt(request, content=patched)

    _verifying(peer, agent)
    response = face.run(client(peer, role="catalog", **_hooked(hook)).push_resources(sample_push()))

    got = peer.only()
    assert got.body == patched
    # The signature verifies over the bytes that arrived, not the ones first rendered.
    assert got.verdict is not None
    assert got.verdict.valid, got.verdict.reason
    assert got.header("content-digest") == content_digest(patched)
    # The stale length the hook carried over is dropped, not sent.
    assert got.header("content-length") == str(len(patched))
    assert got.header("x-request-id") == _REQUEST_ID
    # The reply is decoded as usual.
    assert type(response).__name__ == "PushResourcesResponse"


@pytest.mark.parametrize(
    "header",
    [("Host", "elsewhere.test"), ("Content-Length", "999")],
    ids=["host", "content-length"],
)
def test_a_transport_header_set_by_the_hook_never_reaches_the_peer(
    face: Face,
    peer: Peer,
    client: ClientFactory,
    agent: Agent,
    peers: Callable[..., Peer],
    header: tuple[str, str],
) -> None:
    """Host and Content-Length are computed from the planned URL and the bytes sent.

    A hook that sets either is not refused: its value is dropped. A Host the hook chose
    would move the request to another virtual host behind the address the SDK checked,
    and the signature would still verify, because it covers the planned URL rather than
    the Host header. A Content-Length the hook chose would contradict the body.
    """

    name, value = header

    def hook(request: httpx.Request) -> httpx.Request:
        headers = dict(request.headers)
        headers[name] = value
        return _rebuilt(request, headers=headers)

    _verifying(peer, agent)
    face.run(client(peer, role="catalog", **_hooked(hook)).push_resources(sample_push()))

    got = peer.only()
    assert got.verdict is not None
    assert got.verdict.valid, got.verdict.reason
    assert got.url == peer.url_for(_PUSH_PATH)
    assert got.header("host") == peer.host
    assert got.body == _baseline_body(face, client, peers, agent)
    assert got.header("content-length") == str(len(got.body))


def test_a_patched_request_refused_by_the_peer_surfaces_the_typed_refusal(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    """The lane's motivating case, end to end.

    A valid request passes local validation, the hook breaks one entry, the peer accepts
    the SIGNATURE over the patched bytes and refuses the CONTENT with a typed reason. The
    caller reads that refusal from CallError: the class, the status, the Connect code and
    the typed protocol reason.
    """

    def hook(request: httpx.Request) -> httpx.Request:
        message = json.loads(request.content)
        message["entries"][0]["path"] = "no-leading-slash"
        return _rebuilt(request, content=json.dumps(message).encode())

    def refuse_malformed_entries(request: Request) -> Answer:
        entry = request.json()["entries"][0]
        if not entry["path"].startswith("/"):
            return Answer.json(_CATALOG_REJECTION["envelope"], _CATALOG_REJECTION["http_status"])
        return Answer.json({"ver": ProtocolVersion})

    peer.verify_with(agent.resolver())
    peer.route(_PUSH_PATH, refuse_malformed_entries)
    with pytest.raises(CallError) as caught:
        face.run(client(peer, role="catalog", **_hooked(hook)).push_resources(sample_push()))

    verdict = peer.only().verdict
    assert verdict is not None
    assert verdict.valid, "the peer must have refused the content, not the signature"
    failure = caught.value
    assert failure.kind is CallErrorKind.REFUSED
    assert failure.op == "push resources"
    assert failure.status == _CATALOG_REJECTION["http_status"]
    assert failure.reason == _CATALOG_REJECTION["code"]
    assert failure.code == _CATALOG_REJECTION["code"]
    assert failure.peer_message == _CATALOG_REJECTION["peer_message"]
    assert_recorded_reason(failure.detail, _CATALOG_REJECTION["expect"])


def test_the_planned_url_compares_the_way_httpx_normalizes_it(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """A base URL spelled other than the way httpx normalizes it is the same URL once
    httpx parses it: the host is lowercased there.

    The hook hands back the request it received, whose URL httpx already normalized. A
    comparison against the raw planned string would refuse a hook that changed nothing.
    """
    peer.answer(Answer.json({"ver": ProtocolVersion}))
    spelled = peer.url.replace(peer.name, peer.name.upper())
    assert spelled != peer.url
    sdk = client(peer, role="catalog", **_hooked(lambda request: request, base_url=spelled))
    face.run(sdk.push_resources(sample_push()))

    assert peer.only().url == peer.url_for(_PUSH_PATH)


def test_without_a_signer_the_hook_may_set_authorization(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """With no signer configured nothing collides with a hook's header, so none is
    refused."""

    def hook(request: httpx.Request) -> httpx.Request:
        headers = dict(request.headers)
        headers["Authorization"] = "Bearer hook-token"
        return _rebuilt(request, headers=headers)

    peer.answer(Answer.json({"ver": ProtocolVersion}))
    face.run(
        client(peer, role="catalog", **_hooked(hook, signer=None)).push_resources(sample_push())
    )

    sent = peer.only()
    assert sent.header("authorization") == "Bearer hook-token"
    assert sent.header("signature") is None


def test_discovery_attribution_reads_the_callers_message_not_the_patched_one(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    """A flat offer list is attributed to the query's only URI. That URI is the one the
    caller asked about, even when the hook rewrote the URIs on the wire."""
    offer, public = signed_offer()

    def hook(request: httpx.Request) -> httpx.Request:
        message = json.loads(request.content)
        message["uris"] = ["https://site.test/rewritten"]
        return _rebuilt(request, content=json.dumps(message).encode())

    _verifying(peer, agent, Answer.json({**verb_answer(), "offers": [offer]}))
    sdk = client(peer, **_hooked(hook, verifier=offer_verifier(public)))
    query = discover_query()
    result = face.run(sdk.discover(query))

    got = peer.only()
    assert got.verdict is not None
    assert got.verdict.valid, got.verdict.reason
    assert got.json()["uris"] == ["https://site.test/rewritten"]
    assert got.url == peer.url_for(_DISCOVER_PATH)
    assert [g.uri for g in result.groups] == query["uris"]
    assert len(result.groups[0].result.verified) == 1


# ---------------------------------------------------------------------------
# Refusals: each is MALFORMED, local, and sends nothing
# ---------------------------------------------------------------------------


def _assert_refused_unsent(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent, hook: Any
) -> CallError:
    _verifying(peer, agent)
    with pytest.raises(CallError) as caught:
        face.run(client(peer, role="catalog", **_hooked(hook)).push_resources(sample_push()))
    assert caught.value.kind is CallErrorKind.MALFORMED
    assert caught.value.op == "push resources"
    assert caught.value.status is None
    assert peer.requests == [], "a refused hook result must never reach the wire"
    return caught.value


@pytest.mark.parametrize("name", _SIGNER_HEADERS)
def test_a_hook_that_sets_a_signer_header_is_refused(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent, name: str
) -> None:
    def hook(request: httpx.Request) -> httpx.Request:
        headers = dict(request.headers)
        headers[name] = "set-by-the-hook"
        return _rebuilt(request, headers=headers)

    _assert_refused_unsent(face, peer, client, agent, hook)


@pytest.mark.parametrize(
    "url",
    [
        "{base}/fora.v1.CatalogService/RemoveResources",
        "https://elsewhere.test/fora.v1.CatalogService/PushResources",
        "http://{host}/fora.v1.CatalogService/PushResources",
        "https://{name}:8443/fora.v1.CatalogService/PushResources",
        "{base}" + _PUSH_PATH + "?extra=1",
    ],
    ids=["other-method", "other-host", "other-scheme", "other-port", "added-query"],
)
def test_a_hook_that_moves_the_request_to_another_url_is_refused(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent, url: str
) -> None:
    moved = url.format(base=peer.url, host=peer.host, name=peer.name)
    _assert_refused_unsent(face, peer, client, agent, lambda request: _rebuilt(request, url=moved))


@pytest.mark.parametrize("method", ["GET", "PUT"])
def test_a_hook_that_changes_the_method_is_refused(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent, method: str
) -> None:
    _assert_refused_unsent(
        face, peer, client, agent, lambda request: _rebuilt(request, method=method)
    )


def test_a_hook_that_raises_is_refused_and_carries_the_cause(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
    boom = RuntimeError("the hook failed")

    def hook(_request: httpx.Request) -> httpx.Request:
        raise boom

    failure = _assert_refused_unsent(face, peer, client, agent, hook)
    assert failure.cause is boom or failure.__cause__ is boom
