"""The peer of the harness, shown to do what its docstrings say about a failing route and
about close."""

from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Any

from harness.answers import Answer, Request

if TYPE_CHECKING:
    from collections.abc import Callable

    from harness.peers import Peer

_WAIT_S = 10.0


def test_a_route_that_raises_is_kept_for_the_teardown_and_answers_500(
    peer: Peer, own_client: Callable[..., Any]
) -> None:
    def broken(_request: Request) -> Answer:
        raise ValueError("the route's own failure")

    peer.route("/broken", broken)
    peer.route("/fine", Answer.bytes(b"ok"))

    assert own_client(peer).get(peer.url_for("/fine")).status_code == 200
    assert peer.failures == [], "a route that answers records no failure"
    assert own_client(peer).get(peer.url_for("/broken")).status_code == 500
    failures = peer.take_failures()

    assert [str(failure) for failure in failures] == ["the route's own failure"]
    assert peer.failures == [], "taking the failures empties them for the teardown"


def test_close_opens_the_gate_of_a_request_that_is_still_held(
    peer: Peer, own_client: Callable[..., Any]
) -> None:
    gate = peer.hold("/held")
    peer.route("/held", Answer.bytes(b"released"))
    outcome: list[int] = []
    client = own_client(peer)
    url = peer.url_for("/held")
    caller = threading.Thread(target=lambda: outcome.append(client.get(url).status_code))
    caller.start()
    assert gate.arrived.get(timeout=_WAIT_S), "the request never reached the gate"
    assert caller.is_alive(), "the gate did not hold the request"

    peer.close()
    caller.join(timeout=_WAIT_S)

    assert not caller.is_alive(), "close left the held request waiting"
    assert outcome == [200]
