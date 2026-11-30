"""The guarded clients carry the SSRF guard's redirect-depth cap (the input->verdict
predicate parity for redirect + host-set lives in test_resolvers_wba_ssrf.py, next to the
address/scheme replays).

The real httpx client is configured to the same redirect cap the shared corpus pins
(max_redirects). The real-dial confirmation, each chain of that corpus followed or
refused through each guarded client, is a peer test, in test_peer_guarded_redirects.py.
The overall wall-clock budget of one read is pinned against a live peer, in
test_peer_fetch_deadline.py.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

import httpx
import pytest

from fora_sdk.resolvers._http import guarded_async_client, guarded_client
from fora_sdk.resolvers._ssrf import MAX_REDIRECTS

if TYPE_CHECKING:
    from collections.abc import Callable


@pytest.mark.parametrize("factory", [guarded_client, guarded_async_client])
def test_the_guarded_clients_carry_the_shared_redirect_cap(
    factory: Callable[[], httpx.Client | httpx.AsyncClient],
) -> None:
    """Each guarded factory, the sync one and the async one, builds its client to follow
    redirects with the corpus's redirect cap, not httpx's default of 20. This reads the
    built client's settings; the peer test dials a redirect chain through each."""
    client = factory()
    try:
        assert client.max_redirects == MAX_REDIRECTS
        assert client.follow_redirects is True
    finally:
        if isinstance(client, httpx.AsyncClient):
            asyncio.run(client.aclose())
        else:
            client.close()
