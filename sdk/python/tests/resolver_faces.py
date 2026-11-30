"""How the Python suites call the resolver faces through the public API.

``fetch_once`` runs one offer-directory fetch to completion, for every suite that needs
the result of a ``DirectoryFetch`` outside a coroutine.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from wire.models import WBAFile

    from fora_sdk.resolvers import DirectoryFetch


def fetch_once(fetch: DirectoryFetch, domain: str) -> WBAFile | None:
    """What one call of ``fetch`` for ``domain`` returns, run to completion.

    ``DirectoryFetch`` is declared as returning an ``Awaitable``, which ``asyncio.run``
    does not accept; awaiting it inside a coroutine is what gives the call a type instead
    of an ignore comment.
    """

    async def once() -> WBAFile | None:
        return await fetch(domain)

    return asyncio.run(once())
