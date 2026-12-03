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

import pytest
from harness import peernet
from harness.origin import caused_by

from fora_sdk.resolvers import read_revocation_list
from fora_sdk.resolvers._fetch import _TOTAL_FETCH_DEADLINE_S
from fora_sdk.resolvers.errors import DirectoryUnavailableError

if TYPE_CHECKING:
    from http.server import BaseHTTPRequestHandler

pytestmark = pytest.mark.peer

#: How long after the budget the read may return: the worker that holds the stalled read is
#: abandoned at the budget, so the caller returns at once.
_SLACK_S = 5.0


def test_a_body_that_never_ends_is_cut_at_the_read_budget() -> None:
    stop = threading.Event()

    def trickle(handler: BaseHTTPRequestHandler, _peer: peernet.Peer) -> None:
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        handler.end_headers()
        # The trickle ends on its own well past the budget, so a read the budget fails to
        # cut returns its body and the test fails instead of hanging.
        end = time.monotonic() + _TOTAL_FETCH_DEADLINE_S + 2 * _SLACK_S
        try:
            while not stop.wait(1.0) and time.monotonic() < end:
                handler.wfile.write(b" ")
                handler.wfile.flush()
        except OSError:
            return  # the abandoned read's connection was closed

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
