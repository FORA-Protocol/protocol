"""The httpx transports a client test hands a client: a handler behind ``httpx.MockTransport``.

What is under test is the protocol behaviour (the URL, the envelope, the routing, the
verification and the failure taxonomy), not httpx, so a client test injects a transport
whose answer the test writes. ``Responder`` builds the sync and async httpx clients over
one handler, and every other answer here is a ``Responder``: ``Recorder`` keeps what it
was handed and answers each request with one fixed response. ``signed_peer.SignedPeer`` is
one too, with a handler that verifies the request first.

``fixed`` is the harness's one handler that ignores its request: it holds the rule for what
a fixed answer's body is, and ``Recorder`` and ``SignedPeer.answering`` are both built on it.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Protocol

import httpx

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    #: Header fields as a mapping, or as (name, value) lines so one name may repeat.
    Headers = Mapping[str, str] | Sequence[tuple[str, str]]


def fixed(
    body: Any, status: int = 200, headers: Headers | None = None
) -> Callable[[httpx.Request], httpx.Response]:
    """A handler that answers every request with ``body`` under ``status`` and ``headers``,
    whatever the request was: ``bytes`` are sent as they are, anything else as JSON."""

    def respond(_request: httpx.Request) -> httpx.Response:
        if isinstance(body, bytes):
            return httpx.Response(status, content=body, headers=headers)
        return httpx.Response(status, json=body, headers=headers)

    return respond


class Transports(Protocol):
    """What a face builds its httpx client from: a ``Responder``, or any answer shaped
    like one."""

    def sync(self) -> httpx.Client: ...

    def async_(self) -> httpx.AsyncClient: ...


class Responder:
    """Transports whose every request ``respond`` answers, for a case that checks the request
    or builds its own answer."""

    def __init__(self, respond: Callable[[httpx.Request], httpx.Response]) -> None:
        self._transport = httpx.MockTransport(respond)

    def sync(self) -> httpx.Client:
        return httpx.Client(transport=self._transport)

    def async_(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self._transport)


class Recorder(Responder):
    """Records every request it was handed and answers each with the same response,
    ``fixed(body, status, headers)``: a JSON body, or ``bytes`` exactly as a peer sent them
    (a Connect envelope, or a body that is not JSON at all)."""

    def __init__(self, body: Any, status: int = 200, headers: Headers | None = None) -> None:
        super().__init__(self._respond)
        self._reply = fixed(body, status, headers)
        self.seen: list[httpx.Request] = []

    def _respond(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        return self._reply(request)

    def urls(self) -> list[str]:
        """The URL of every request so far, in order."""
        return [str(request.url) for request in self.seen]

    def body(self, index: int = 0) -> dict[str, Any]:
        """The JSON body of the ``index``-th request."""
        body: dict[str, Any] = json.loads(self.seen[index].content)
        return body
