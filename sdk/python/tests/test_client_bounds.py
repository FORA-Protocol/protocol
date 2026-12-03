"""The response caps bound the READ, on every leg and in both faces.

A cap read off ``response.content`` is a measurement, not a limit: httpx buffers the whole
body before that attribute exists, and decompresses on the way, so the allocation has
already happened by the time the comparison runs. Measured against a local server, 199 KB
of gzip on the wire reached 200 MB resident before a 1 MiB check could fire — and the
peers on three of these legs are hosts another party named: an offer-derived Exchange and
a delivery edge.

So every leg streams and stops one byte past the cap, and asks for ``identity`` encoding
so the cap counts wire bytes too. These tests drive real HTTP against a local server,
because the defect was invisible to a mock transport that hands back a body already in
memory.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import time
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from harness.client import (
    EXCHANGE_HOST,
    FACE_IDS,
    FACES,
    Answerer,
    Face,
    Recorder,
    agent_config,
    agent_signer,
    broker_config,
    call_fails,
    discover_fails,
    fetch_fails,
)
from harness.loopback import loopback_async_client, loopback_client

from fora_sdk import sync as blocking
from fora_sdk.client import BrokerClient, Client
from fora_sdk.client.errors import CallError, CallErrorKind
from fora_sdk.signing_transport import SigningTransport

if TYPE_CHECKING:
    from collections.abc import Iterator

#: Well past the 1 MiB RPC cap once expanded, and small on the wire.
_EXPANDED = b"A" * (32 << 20)
_GZIPPED = gzip.compress(_EXPANDED)


class _Oversized(Answerer[httpx.Request]):
    """Answers every request with an oversized body, gzipped if the client accepted it, and
    records each request."""

    def __init__(self) -> None:
        self.seen: list[httpx.Request] = []

    def _respond(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        if "gzip" in request.headers.get("accept-encoding", ""):
            headers = {"content-type": "application/json", "content-encoding": "gzip"}
            return httpx.Response(200, content=_GZIPPED, headers=headers)
        return httpx.Response(200, content=_EXPANDED, headers={"content-type": "application/json"})


@pytest.fixture
def gzipped() -> Recorder:
    """Answers gzip whatever the client negotiated — a peer breaking its own answer."""
    headers = {"content-type": "application/json", "content-encoding": "gzip"}
    return Recorder.raw(200, _GZIPPED, headers)


@pytest.fixture
def gzipping_rpc_server(gzipped: Recorder) -> Iterator[str]:
    with gzipped.serve() as server:
        yield server.url


@pytest.fixture
def gzipping_server(gzipped: Recorder) -> Iterator[str]:
    """The gzipping peer as a delivery edge, reached through ``loopback_client``: over TLS,
    since the delivery leg dials https only."""
    with gzipped.serve(tls=True) as server:
        yield server.url


@pytest.fixture
def oversized() -> _Oversized:
    return _Oversized()


@pytest.fixture
def oversized_server(oversized: _Oversized) -> Iterator[str]:
    with oversized.serve() as server:
        yield server.url


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_the_rpc_leg_refuses_an_oversized_answer(face: Face, oversized_server: str) -> None:
    caught = discover_fails(face, None, base_url=oversized_server)
    assert caught.kind is CallErrorKind.TOO_LARGE


def test_the_broker_leg_refuses_an_oversized_answer(oversized_server: str) -> None:
    broker = blocking.BrokerClient(agent_config(base_url=oversized_server))
    with broker:
        caught = call_fails(lambda: broker.resolve({}))
    assert caught.kind is CallErrorKind.TOO_LARGE


def test_the_client_negotiates_identity(oversized_server: str, oversized: _Oversized) -> None:
    # httpx's own default is "gzip, deflate", so without an explicit identity the peer is
    # invited to send 200 KB that becomes 200 MB inside the client.
    client = blocking.Client(agent_config(base_url=oversized_server))
    with client:
        call_fails(lambda: client.discover({"exchange": EXCHANGE_HOST}))
    assert oversized.seen[-1].headers["accept-encoding"] == "identity"


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_a_coding_the_client_did_not_negotiate_is_refused(
    face: Face, gzipping_rpc_server: str
) -> None:
    """The peer answers ``identity`` with gzip anyway — the case a running total cannot hold.

    Refused as MALFORMED rather than TOO_LARGE, and refused BEFORE the body is read: the
    decoder expands a whole raw read at once, so by the time a decoded chunk could be
    counted the memory is already spent.
    """
    caught = discover_fails(face, None, base_url=gzipping_rpc_server)
    assert caught.kind is CallErrorKind.MALFORMED
    assert "content-encoding" in str(caught)


def test_an_injected_client_is_not_closed_by_the_sdk(oversized_server: str) -> None:
    injected = httpx.Client(follow_redirects=False)
    with blocking.Client(agent_config(base_url=oversized_server), http=injected):
        pass
    assert not injected.is_closed, "the SDK closed a transport it did not build"
    injected.close()


def test_a_client_the_sdk_built_is_closed_with_it(oversized_server: str) -> None:
    client = blocking.Client(agent_config(base_url=oversized_server))
    with client:
        pass
    assert client._http.is_closed
    assert client._guarded.is_closed


def test_the_async_client_is_a_context_manager() -> None:
    async def run() -> bool:
        async with Client(agent_config()) as client:
            return client is not None

    assert asyncio.run(run()) is True


def test_the_broker_client_is_a_context_manager() -> None:
    async def run() -> bool:
        async with BrokerClient(broker_config()) as broker:
            return broker is not None

    assert asyncio.run(run()) is True


@pytest.mark.parametrize("face", FACES, ids=FACE_IDS)
def test_the_delivery_deadline_covers_proof_minting(face: Face) -> None:
    """The budget bounds the whole fetch, not the round trip after signing finished.

    Minting may call out to a custody backend bounded only by that backend's own client, so
    a timeout applied to the round trip alone left "bounds one content fetch" untrue: the
    call took as long as signing took and then started a fresh full budget on top. Measured
    before this at 3.0 s against a 0.5 s budget.

    NOT_SIGNABLE, which is what Go answers for the same condition — its Fetch runs one
    context across both halves. It does not interrupt signing; what it bounds is the total.
    """

    class _SlowSigner(SigningTransport):
        def sign_agent_binding(self, *, url: str, window: Any) -> Any:
            time.sleep(0.3)
            return super().sign_agent_binding(url=url, window=window)

    caught = fetch_fails(face, None, signer=agent_signer(cls=_SlowSigner), content_timeout_sec=0.05)
    assert caught.kind is CallErrorKind.NOT_SIGNABLE
    assert "budget" in str(caught)


# The DELIVERY leg's coding refusal, which the RPC tests above do not reach. Its refusal
# path carries the tightest bound in the client — 4 KiB — so it is the site an unnegotiated
# coding overshoots furthest, and it was the one with no test at all. The edge serves TLS
# and the client is handed one that trusts it, the way a deployment reaches a private edge.
def test_the_delivery_leg_refuses_a_coding_it_did_not_negotiate(gzipping_server: str) -> None:
    client = blocking.Client(agent_config(), http=loopback_client())
    with client:
        caught = call_fails(lambda: client.fetch(f"{gzipping_server}/x"))
    assert caught.kind is CallErrorKind.MALFORMED
    assert "content-encoding" in str(caught)


def test_the_async_delivery_leg_refuses_it_too(gzipping_server: str) -> None:
    async def run() -> CallError:
        async with loopback_async_client() as http:
            client = Client(agent_config(), http=http)
            async with client:
                with pytest.raises(CallError) as caught:
                    await client.fetch(f"{gzipping_server}/x")
            return caught.value

    assert asyncio.run(run()).kind is CallErrorKind.MALFORMED


def test_the_delivery_leg_negotiates_identity(gzipping_server: str, gzipped: Recorder) -> None:
    client = blocking.Client(agent_config(), http=loopback_client())
    with client, contextlib.suppress(CallError):
        client.fetch(f"{gzipping_server}/x")
    assert gzipped.seen[-1].headers["accept-encoding"] == "identity"
