"""One GET through each of the SDK's public guarded factories, for the suites that drive
both alike.

``GETS`` maps each factory's name, ``guarded_client`` and ``guarded_async_client``, to a
:data:`Get`: it builds a client from that factory, sends one GET and closes the client,
running the async one's loop to completion, so a test drives either the same way and a
refusal raises out of the call. ``verify`` is the factory's trust parameter, and any other
keyword goes to the client's ``get``.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from fora_sdk.resolvers import guarded_async_client, guarded_client

if TYPE_CHECKING:
    import ssl
    from collections.abc import Callable

    import httpx

    #: A GET of a URL through one of the guarded factories, with ``verify`` as its trust
    #: parameter.
    Get = Callable[..., httpx.Response]

#: The per-request timeout: a dial that went around the guard would wait on the network,
#: and this ends it as a timeout, never as the guard's refusal.
TIMEOUT_S = 2.0


def _sync_get(url: str, verify: ssl.SSLContext | None = None, **request: Any) -> httpx.Response:
    with guarded_client(verify=verify, timeout=TIMEOUT_S) as client:
        return client.get(url, **request)


def _async_get(url: str, verify: ssl.SSLContext | None = None, **request: Any) -> httpx.Response:
    async def run() -> httpx.Response:
        async with guarded_async_client(verify=verify, timeout=TIMEOUT_S) as client:
            return await client.get(url, **request)

    return asyncio.run(run())


#: Each guarded factory's GET, by the factory's name.
GETS: dict[str, Get] = {"guarded_client": _sync_get, "guarded_async_client": _async_get}
