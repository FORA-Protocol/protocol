"""Both guarded factories re-check every redirect hop, driven at a live peer.

The peer (``peernet.serve``) is the first hop, on an address the guard passes, reached
through the SDK's normal path: ``guarded_client`` and ``guarded_async_client``, the guard
on, the peer trusted through ``verify=`` alone. Its answer redirects, so each refusal
comes from the next hop, which httpx sends through the same guarded transport as the
first. A redirect into each reserved address of the shared corpus is refused at that
hop's dial, and a redirect to plaintext http is refused by its scheme before any dial.
Either way only the redirecting request reaches the peer.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import peernet
import pytest
from conftest import GO_RESOLVERS_TESTDATA, load_json

from fora_sdk import refusal_reason
from fora_sdk.resolvers import SsrfError, guarded_async_client, guarded_client

if TYPE_CHECKING:
    import ssl
    from collections.abc import Callable

    import httpx

    #: A GET through one of the guarded factories, with ``verify=`` as its trust parameter.
    Get = Callable[[ssl.SSLContext, str], httpx.Response]

pytestmark = pytest.mark.peer

# Every reserved row of the shared corpus, as the host of a URL: an IPv6 literal is
# bracketed, and a zone in it is written the RFC 6874 way.
_ROWS = [
    v
    for v in load_json(GO_RESOLVERS_TESTDATA / "ssrf-address-vectors.json")["vectors"]
    if v["outcome"] != "accepted"
]
_RESERVED = {
    v["name"]: ("[" + v["addr"].replace("%", "%25") + "]" if ":" in v["addr"] else v["addr"])
    for v in _ROWS
}
_OUTCOMES = {v["name"]: v["outcome"] for v in _ROWS}

#: The per-request timeout: a hop that went around the guard would wait on the network,
#: and this ends it as a timeout, never as the guard's refusal.
_TIMEOUT_S = 2.0


def _sync_get(verify: ssl.SSLContext, url: str) -> httpx.Response:
    with guarded_client(verify=verify, timeout=_TIMEOUT_S) as client:
        return client.get(url)


def _async_get(verify: ssl.SSLContext, url: str) -> httpx.Response:
    async def run() -> httpx.Response:
        async with guarded_async_client(verify=verify, timeout=_TIMEOUT_S) as client:
            return await client.get(url)

    return asyncio.run(run())


_FACTORIES = {"guarded_client": _sync_get, "guarded_async_client": _async_get}


def _to_reserved(path: str) -> peernet.Answer:
    """/to/<row> redirects to the reserved address of that corpus row."""
    return 302, {"Location": f"https://{_RESERVED[path.removeprefix('/to/')]}/latest/"}


@pytest.mark.parametrize("get", _FACTORIES.values(), ids=_FACTORIES.keys())
def test_a_redirect_into_each_reserved_address_is_refused_at_the_dial(get: Get) -> None:
    assert _RESERVED, "the address corpus has no reserved row"
    with peernet.serve(peernet.by_path(_to_reserved)) as peer:
        for name in _RESERVED:
            with pytest.raises(SsrfError) as caught:
                get(peer.trust(), f"{peer.url}/to/{name}")
            assert f"refused:{refusal_reason(caught.value)}" == _OUTCOMES[name], name

        assert peer.paths() == [f"/to/{name}" for name in _RESERVED]


@pytest.mark.parametrize("get", _FACTORIES.values(), ids=_FACTORIES.keys())
def test_a_redirect_to_plaintext_http_is_refused_before_a_dial(get: Get) -> None:
    # The Location names the peer's own host and port over http, so a dial of it would be
    # a second connection the peer accepts.
    host: list[str] = []
    with peernet.serve(
        peernet.by_path(lambda _path: (302, {"Location": f"http://{host[0]}/0"}))
    ) as peer:
        host.append(peer.host)
        with pytest.raises(SsrfError) as caught:
            get(peer.trust(), f"{peer.url}/plain")
        assert refusal_reason(caught.value) == "scheme_refused"

        assert peer.paths() == ["/plain"]
        assert peer.accepted() == 1, "the plaintext target was dialled"
