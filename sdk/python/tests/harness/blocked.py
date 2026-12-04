"""A reserved address the SDK's guard refuses, as a listener that counts connections."""

from __future__ import annotations

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler
from typing import TYPE_CHECKING

from .loopback import LOOPBACK_REFUSAL, CountingServer
from .quiet_log import QuietLog

if TYPE_CHECKING:
    from .peers import Target


@dataclass(frozen=True)
class _BlockedTarget:
    host: str
    url: str


class Blocked:
    """A reserved address (loopback) that the SDK's guard refuses: a plain listener that
    counts the connections it accepts. A test that expects a refusal before the dial
    reads nothing from it, and the fixture fails the test at teardown if a connection
    arrived."""

    def __init__(self) -> None:
        self._server = CountingServer(("127.0.0.1", 0), _refusing_handler())
        self.host = f"127.0.0.1:{self._server.server_address[1]}"
        self.url = f"http://{self.host}"
        self.https_url = f"https://{self.host}"
        #: What the guard says when it refuses to dial this address.
        self.refusal = LOOPBACK_REFUSAL
        self._server.start()

    @property
    def connections(self) -> int:
        """How many connections the listener accepted."""
        with self._server.lock:
            return self._server.connections

    def close(self) -> None:
        """Stop listening."""
        self._server.stop()


def blocked_target(blocked: Blocked) -> Target:
    """``blocked`` as the https target a leg is pointed at."""
    return _BlockedTarget(blocked.host, blocked.https_url)


def _refusing_handler() -> type[BaseHTTPRequestHandler]:
    class Handler(QuietLog, BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()

        def do_POST(self) -> None:
            self.do_GET()

    return Handler
