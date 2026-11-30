"""The recording transport the Python suites inject in place of a network.

A :class:`Recorder` keeps every request it is handed and answers it, so a test reads from
the record whether, where and what a face sent. The answer is one fixed response, or a
function of the request the test passes; two recorders that differ only in their answer
are one recorder with different arguments. It imports nothing from ``fora_sdk``.
"""

from __future__ import annotations

import json as jsonlib
from typing import TYPE_CHECKING, Any

import httpx

if TYPE_CHECKING:
    from collections.abc import Callable


class Recorder:
    """An httpx transport that records every request and answers it: with ``respond``'s
    answer when given, else with ``status`` and a body: ``json`` encoded as JSON, else
    ``content`` as given, else nothing."""

    def __init__(
        self,
        json: Any = None,
        status: int = 200,
        *,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        respond: Callable[[httpx.Request], httpx.Response] | None = None,
    ) -> None:
        self.respond = respond
        self.json = json
        self.status = status
        self.content = content
        self.headers = headers or {}
        self.seen: list[httpx.Request] = []

    @classmethod
    def raw(
        cls, status: int, content: bytes = b"", headers: dict[str, str] | None = None
    ) -> Recorder:
        """A recorder answering ``status`` with ``content`` as given, not as JSON."""
        return cls(status=status, content=content, headers=headers)

    def _respond(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        if self.respond is not None:
            return self.respond(request)
        if self.json is not None:
            return httpx.Response(self.status, json=self.json, headers=self.headers)
        return httpx.Response(self.status, content=self.content or b"", headers=self.headers)

    def transport(self) -> httpx.MockTransport:
        """The transport itself, for a client the test builds with other settings."""
        return httpx.MockTransport(self._respond)

    def sync(self) -> httpx.Client:
        """A new client over this recorder."""
        return httpx.Client(transport=self.transport())

    def async_(self) -> httpx.AsyncClient:
        """A new async client over this recorder."""
        return httpx.AsyncClient(transport=self.transport())

    def urls(self) -> list[str]:
        """The URL of every request so far, in order."""
        return [str(request.url) for request in self.seen]

    def body(self, index: int = 0) -> Any:
        """The JSON body of the request at ``index``."""
        return jsonlib.loads(self.seen[index].content)
