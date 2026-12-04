"""Real-dial behavioral convergence for the SSRF guard's redirect-depth cap and its
overall wall-clock budget — the sdk/python behavioral half (the input->verdict
predicate parity for redirect + host-set lives in test_resolvers_wba_ssrf.py, next
to the address/scheme replays).

The real httpx client is configured to the same redirect cap the shared corpus
pins (max_redirects), and the deadline test proves a stalled answer is bounded
rather than pinning the caller forever.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import httpx
import pytest
from harness.answers import Answer

from fora_sdk.resolvers._fetch import fetch_strict
from fora_sdk.resolvers._http import guarded_client
from fora_sdk.resolvers._ssrf import MAX_REDIRECTS
from fora_sdk.resolvers.errors import DirectoryUnavailableError

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.peers import Peer


def test_redirect_depth_cap_real_dial(peer: Peer, guard_client: Callable[..., Any]) -> None:
    """The real guarded httpx client follows exactly MAX_REDIRECTS hops and refuses
    the next — the real-dial confirmation that the client honors the shared corpus.

    Uses the guard-ALWAYS transport (ssrf_guard) with the SAME max_redirects the
    factory sets, against a peer on an address the guard passes, so this exercises the
    cap, not the address guard. The peer answers ``/<n>`` with a 302 to ``/<n-1>`` and
    ``/0`` with a 200.
    """
    for hops in range(1, MAX_REDIRECTS + 2):
        peer.route(f"/{hops}", Answer.redirect(f"/{hops - 1}"))
    peer.route("/0", Answer.json({}))
    client = guard_client(peer, max_redirects=MAX_REDIRECTS)
    # Exactly at the cap: followed to the 200 terminal.
    assert client.get(peer.url_for(f"/{MAX_REDIRECTS}")).status_code == 200
    # One hop over the cap: refused (httpx raises TooManyRedirects).
    with pytest.raises(httpx.TooManyRedirects):
        client.get(peer.url_for(f"/{MAX_REDIRECTS + 1}"))


def test_total_wall_clock_budget_bounds_a_stalled_answer(peer: Peer) -> None:
    """A peer that sends its headers and then holds the connection must not pin the fetch
    past the overall budget.

    httpx's timeout is per-phase, and the guarded backend's getaddrinfo is outside it, so a
    fetch carries an OVERALL wall-clock budget. The peer holds its answer open far longer
    than the budget this fetch is given, so only the budget can end it, and it ends it as
    an outage whose cause is the budget's own ``TimeoutError``, not an httpx timeout.
    """
    peer.answer(Answer.stall(b"{"))
    with (
        guarded_client(verify=peer.trust) as client,
        pytest.raises(DirectoryUnavailableError) as caught,
    ):
        fetch_strict(client, peer.url_for("/doc"), deadline_s=0.3)

    assert [request.path for request in peer.requests] == ["/doc"], "the fetch reached the peer"
    assert isinstance(caught.value.__cause__, TimeoutError)
    assert "budget" in str(caught.value.__cause__)
