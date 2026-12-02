"""The httpx transports a client test hands a client: a handler behind ``httpx.MockTransport``.

What is under test is the protocol behaviour (the URL, the envelope, the routing, the
verification and the failure taxonomy), not httpx, so a client test injects a transport
whose answer the test writes. ``Responder`` builds the sync and async httpx clients over
one handler, and every other answer here is a ``Responder``: ``Recorder`` keeps what it
was handed and answers a fixed JSON body, and ``RawRecorder`` answers raw bytes.
``signed_peer.SignedPeer`` is one too, with a handler that verifies the request first.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Protocol

import httpx

if TYPE_CHECKING:
    from collections.abc import Callable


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
    """Records every request it was handed and answers each with the same response: a
    fixed JSON body, under ``status``."""

    def __init__(self, answer: Any, status: int = 200) -> None:
        super().__init__(self._respond)
        self.answer = answer
        self.status = status
        self.seen: list[httpx.Request] = []

    def _respond(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        return self.reply()

    def reply(self) -> httpx.Response:
        """The response every request gets."""
        return httpx.Response(self.status, json=self.answer)

    def body(self, index: int = 0) -> dict[str, Any]:
        """The JSON body of the ``index``-th request."""
        body: dict[str, Any] = json.loads(self.seen[index].content)
        return body


class RawRecorder(Recorder):
    """A ``Recorder`` whose answer is raw bytes under the given headers, not a JSON body:
    a Connect envelope exactly as a peer sent it, or a body that is not JSON at all."""

    def __init__(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None):
        super().__init__(body, status)
        self.headers = headers or {}

    def reply(self) -> httpx.Response:
        return httpx.Response(self.status, content=self.answer, headers=self.headers)
