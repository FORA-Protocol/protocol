"""One read through the guarded client is bounded by an overall wall-clock budget.

httpx's timeout is per phase: a peer that sends one byte every second never trips the read
timeout, and neither does a ``getaddrinfo`` that never answers, which runs before httpx
sees the connection. So each read runs under one budget for the whole GET, and a peer
that never finishes its body is cut there. The peer is live, on the peer network, reached
through the SDK's normal guarded path with the run's test CA as the trust parameter; the
budget is the production one.
"""

from __future__ import annotations

import threading
import time
from typing import TYPE_CHECKING

import httpx
import pytest
from harness import peernet
from harness.client import caused_by

from fora_sdk.resolvers import read_revocation_list
from fora_sdk.resolvers._fetch import _TOTAL_FETCH_DEADLINE_S
from fora_sdk.resolvers.errors import DirectoryUnavailableError

if TYPE_CHECKING:
    from collections.abc import Iterator

pytestmark = pytest.mark.peer

#: How long after the budget the read may return: the worker that holds the stalled read is
#: abandoned at the budget, so the caller returns at once.
_SLACK_S = 5.0


def test_a_body_that_never_ends_is_cut_at_the_read_budget() -> None:
    stop = threading.Event()

    class Trickle(httpx.SyncByteStream):
        """One space a second. The trickle ends on its own well past the budget, so a read
        the budget fails to cut returns its body and the test fails instead of hanging."""

        def __iter__(self) -> Iterator[bytes]:
            end = time.monotonic() + _TOTAL_FETCH_DEADLINE_S + 2 * _SLACK_S
            while not stop.wait(1.0) and time.monotonic() < end:
                yield b" "

    def trickle(_request: httpx.Request, _peer: peernet.Peer) -> httpx.Response:
        # A body given as a stream carries no length, so the peer sends it as the stream
        # yields it and ends it by closing the connection.
        return httpx.Response(200, headers={"Content-Type": "application/json"}, stream=Trickle())

    with peernet.serve(trickle) as peer:
        start = time.monotonic()
        try:
            with pytest.raises(DirectoryUnavailableError) as raised:
                read_revocation_list(f"{peer.url}/revocation.json", verify=peer.trust())
            elapsed = time.monotonic() - start
        finally:
            stop.set()

        assert peer.paths() == ["/revocation.json"]
    assert caused_by(raised.value, TimeoutError) is not None, repr(raised.value)
    assert _TOTAL_FETCH_DEADLINE_S <= elapsed < _TOTAL_FETCH_DEADLINE_S + _SLACK_S, elapsed
