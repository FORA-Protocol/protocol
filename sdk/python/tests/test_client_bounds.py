"""The response caps bound the READ, on every leg and in both faces.

A cap read off ``response.content`` is a measurement, not a limit: httpx buffers the whole
body before that attribute exists, and decompresses on the way, so the allocation has
already happened by the time the comparison runs. Measured against a local server, 199 KB
of gzip on the wire reached 200 MB resident before a 1 MiB check could fire — and the
peers on three of these legs are hosts another party named: an offer-derived Exchange and
a delivery edge.

So every leg streams and stops one byte past the cap, and asks for ``identity`` encoding
so the cap counts wire bytes too. These tests drive real HTTP against a peer, because the
defect was invisible to a mock transport that hands back a body already in memory.
"""

from __future__ import annotations

import contextlib
import gzip
import time
from typing import TYPE_CHECKING, Any

import pytest
from harness.answers import Answer
from harness.clients import ClientFactory, client_config, discover_query
from harness.exchange import EXCHANGE_HOST

from fora_sdk import sync as blocking
from fora_sdk.client import BrokerClient, Client
from fora_sdk.client.errors import CallError, CallErrorKind
from fora_sdk.signing_transport import SigningTransport

if TYPE_CHECKING:
    from harness.agent import Agent
    from harness.answers import Request
    from harness.faces import Face
    from harness.peers import Peer

#: Well past the 1 MiB RPC cap once expanded, and small on the wire.
_EXPANDED = b"A" * (32 << 20)
_GZIPPED = gzip.compress(_EXPANDED)

#: Answers gzip whatever the client negotiated — a peer breaking its own answer.
_GZIPPED_ANSWER = Answer.bytes(
    _GZIPPED, headers={"content-type": "application/json", "content-encoding": "gzip"}
)


def _oversized(request: Request) -> Answer:
    """An oversized body, gzipped if the client accepted it."""
    if "gzip" in (request.header("accept-encoding") or ""):
        return _GZIPPED_ANSWER
    return Answer.bytes(_EXPANDED, headers={"content-type": "application/json"})


def test_the_rpc_leg_refuses_an_oversized_answer(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(_oversized)
    with pytest.raises(CallError) as caught:
        face.run(client(peer).discover(discover_query()))
    assert caught.value.kind is CallErrorKind.TOO_LARGE


def test_the_broker_leg_refuses_an_oversized_answer(peer: Peer, agent: Agent) -> None:
    peer.answer(_oversized)
    broker = blocking.BrokerClient(client_config(agent, peer.url), verify=peer.trust)
    with broker, pytest.raises(CallError) as caught:
        broker.resolve({})
    assert caught.value.kind is CallErrorKind.TOO_LARGE


def test_the_client_negotiates_identity(peer: Peer, agent: Agent) -> None:
    # httpx's own default is "gzip, deflate", so without an explicit identity the peer is
    # invited to send 200 KB that becomes 200 MB inside the client.
    peer.answer(_oversized)
    sdk = blocking.Client(client_config(agent, peer.url), verify=peer.trust)
    with sdk, pytest.raises(CallError):
        sdk.discover({"exchange": EXCHANGE_HOST})
    assert peer.requests[-1].header("accept-encoding") == "identity"


def test_a_coding_the_client_did_not_negotiate_is_refused(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    """The peer answers ``identity`` with gzip anyway — the case a running total cannot hold.

    Refused as MALFORMED rather than TOO_LARGE, and refused BEFORE the body is read: the
    decoder expands a whole raw read at once, so by the time a decoded chunk could be
    counted the memory is already spent.
    """
    peer.answer(_GZIPPED_ANSWER)
    with pytest.raises(CallError) as caught:
        face.run(client(peer).discover(discover_query()))
    assert caught.value.kind is CallErrorKind.MALFORMED
    assert "content-encoding" in str(caught.value)


def test_an_injected_client_is_not_closed_by_the_sdk(
    peer: Peer, agent: Agent, own_client: ClientFactory
) -> None:
    injected = own_client(peer, follow_redirects=False)
    with blocking.Client(client_config(agent, peer.url), http=injected):
        pass
    assert not injected.is_closed, "the SDK closed a transport it did not build"


def test_a_client_the_sdk_built_is_closed_with_it(agent: Agent) -> None:
    client = blocking.Client(client_config(agent, "https://exchange.fora.test"))
    with client:
        pass
    assert client._http.is_closed
    assert client._guarded.is_closed


def test_the_async_client_is_a_context_manager(async_face: Face, agent: Agent) -> None:
    async def run() -> bool:
        async with Client(client_config(agent, "https://exchange.fora.test")) as sdk:
            return sdk is not None

    assert async_face.run(run()) is True


def test_the_broker_client_is_a_context_manager(async_face: Face, agent: Agent) -> None:
    async def run() -> bool:
        async with BrokerClient(client_config(agent, "https://broker.fora.test")) as broker:
            return broker is not None

    assert async_face.run(run()) is True


def test_the_delivery_deadline_covers_proof_minting(
    face: Face, peer: Peer, client: ClientFactory, agent: Agent
) -> None:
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

    sdk = client(peer, signer=agent.signer(cls=_SlowSigner), content_timeout_sec=0.05)
    with pytest.raises(CallError) as caught:
        face.run(sdk.fetch(peer.url_for("/doc")))
    assert caught.value.kind is CallErrorKind.NOT_SIGNABLE
    assert "budget" in str(caught.value)


# The DELIVERY leg's coding refusal, which the RPC tests above do not reach. Its refusal
# path carries the tightest bound in the client — 4 KiB — so it is the site an unnegotiated
# coding overshoots furthest, and it was the one with no test at all.
def test_the_delivery_leg_refuses_a_coding_it_did_not_negotiate(
    face: Face, peer: Peer, client: ClientFactory
) -> None:
    peer.answer(_GZIPPED_ANSWER)
    with pytest.raises(CallError) as caught:
        face.run(client(peer).fetch(peer.url_for("/x")))
    assert caught.value.kind is CallErrorKind.MALFORMED
    assert "content-encoding" in str(caught.value)


def test_the_delivery_leg_negotiates_identity(peer: Peer, agent: Agent) -> None:
    peer.answer(_GZIPPED_ANSWER)
    with (
        blocking.Client(client_config(agent, peer.url), verify=peer.trust) as sdk,
        contextlib.suppress(CallError),
    ):
        sdk.fetch(peer.url_for("/x"))
    assert peer.requests[-1].header("accept-encoding") == "identity"
