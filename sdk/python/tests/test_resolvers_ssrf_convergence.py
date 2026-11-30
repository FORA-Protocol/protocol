"""Real-dial behavioral convergence for the SSRF guard's redirect-depth cap — the
sdk/python behavioral half (the input->verdict predicate parity for redirect + host-set
lives in test_resolvers_wba_ssrf.py, next to the address/scheme replays).

The real httpx client is configured to the same redirect cap the shared corpus
pins (max_redirects). The overall wall-clock budget of one read is pinned against a live
peer, in test_peer_fetch_deadline.py.
"""

from __future__ import annotations

import asyncio
import http.server
from typing import TYPE_CHECKING

import httpx
import pytest
from resolvers_listener import serve
from tls_loopback import loopback_client

from fora_sdk.resolvers._http import guarded_async_client, guarded_client
from fora_sdk.resolvers._ssrf import MAX_REDIRECTS

if TYPE_CHECKING:
    from collections.abc import Callable


class _RedirectChainHandler(http.server.BaseHTTPRequestHandler):
    """/n redirects to /(n-1); /0 is the terminal 200. The server's own base URL is
    injected as a class attribute so redirects are absolute."""

    base: str = ""

    def do_GET(self) -> None:
        try:
            n = int(self.path.lstrip("/"))
        except ValueError:
            n = 0
        if n <= 0:
            self.send_response(200)
            self.end_headers()
            return
        self.send_response(302)
        self.send_header("Location", f"{self.base}/{n - 1}")
        self.end_headers()

    def log_message(self, *_a: object) -> None:
        return


@pytest.mark.parametrize("factory", [guarded_client, guarded_async_client])
def test_the_guarded_clients_carry_the_shared_redirect_cap(
    factory: Callable[[], httpx.Client | httpx.AsyncClient],
) -> None:
    """Each guarded factory, the sync one and the async one, builds its client to follow
    redirects with the corpus's redirect cap, not httpx's default of 20. This reads the
    built client's settings; the next test dials a redirect chain with the sync client's
    cap."""
    client = factory()
    try:
        assert client.max_redirects == MAX_REDIRECTS
        assert client.follow_redirects is True
    finally:
        if isinstance(client, httpx.AsyncClient):
            asyncio.run(client.aclose())
        else:
            client.close()


def test_redirect_depth_cap_real_dial() -> None:
    """A client carrying the guarded factory's redirect settings follows exactly
    MAX_REDIRECTS hops and refuses the next — the real-dial confirmation of the cap.

    The origin is a loopback TLS server, which the guarded client refuses by address, so
    the dial goes through an injected client that trusts the origin and takes its
    redirect settings from the guarded client itself; no classifier is patched.
    """
    with guarded_client() as guarded:
        cap = guarded.max_redirects
    with serve(_RedirectChainHandler, tls=True) as server, loopback_client() as client:
        _RedirectChainHandler.base = server.url
        client.max_redirects = cap
        # Exactly at the cap: followed to the 200 terminal.
        assert client.get(f"{server.url}/{MAX_REDIRECTS}").status_code == 200
        # One hop over the cap: refused (httpx raises TooManyRedirects).
        with pytest.raises(httpx.TooManyRedirects):
            client.get(f"{server.url}/{MAX_REDIRECTS + 1}")
