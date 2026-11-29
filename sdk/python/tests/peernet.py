"""The live TLS peer of the peer suites, on the network ``scripts/peer-suites.sh`` builds.

A peer test reaches a real server through the SDK's normal guarded path: the SSRF guard
on, real TLS, no injected transport. No address on a developer's machine passes the
guard, so these tests run only inside the peer-suite container, whose own address is
public address space and is what ``peer.fora.test`` resolves to there. That run mounts
a test CA and a leaf for ``peer.fora.test``, signed by it, at ``/peer-tls``.

``serve()`` listens on that address, on a free port, with the leaf, and yields a
:class:`Peer` whose ``url`` is ``https://peer.fora.test:<port>``. Before it serves it
puts the address through the SDK's own classifier, ``blocked_address``, which the guarded
transports dial through. ``trust()`` is the test CA as the SDK's trust parameter takes
it, an ``ssl.SSLContext`` for ``verify=``. Outside the peer network both fail, and say to
run ``scripts/peer-suites.sh python``.

A peer test module sets ``pytestmark = pytest.mark.peer``; ``sdk/python/pyproject.toml``
deselects the marker by default, and ``peer-suites.sh`` selects it with ``-m peer``.
"""

from __future__ import annotations

import contextlib
import ipaddress
import socket
import ssl
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from fora_sdk.resolvers import blocked_address

if TYPE_CHECKING:
    from collections.abc import Iterator

#: The name the peer is served under; the suite container's hosts entry maps it to itself.
PEER_NAME = "peer.fora.test"

_TLS = Path("/peer-tls")

#: The run's test CA certificate, PEM.
CA_FILE = str(_TLS / "ca.pem")

_OUTSIDE = (
    f"{_TLS} is missing: the peer tests need the peer network and its test CA. "
    "Run them with scripts/peer-suites.sh python"
)


@dataclass(frozen=True)
class Received:
    """One request the peer read: its method and its path."""

    method: str
    path: str


@dataclass(frozen=True)
class _Answer:
    status: int
    content_type: str
    body: bytes


class _Server(ThreadingHTTPServer):
    """A ``ThreadingHTTPServer`` that runs the TLS handshake itself, so it can count the
    connections it accepted apart from the handshakes that completed.

    A client that refuses the leaf aborts the handshake: the connection is counted as
    accepted, and no handshake or request is. That is how a test tells a dial the guard
    let through and TLS refused from a dial that never happened."""

    daemon_threads = True

    def __init__(self, address: tuple[str, int], context: ssl.SSLContext) -> None:
        super().__init__(address, _Handler)
        self.context = context
        self.lock = threading.Lock()
        self.accepted = 0
        self.handshakes = 0
        self.received: list[Received] = []
        self.answers: dict[str, _Answer] = {}

    def get_request(self) -> tuple[Any, Any]:
        raw, address = self.socket.accept()
        with self.lock:
            self.accepted += 1
        wrapped = self.context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
        return wrapped, address

    def finish_request(self, request: Any, client_address: Any) -> None:
        try:
            request.do_handshake()
        except (ssl.SSLError, OSError):
            return
        with self.lock:
            self.handshakes += 1
        super().finish_request(request, client_address)


class _Handler(BaseHTTPRequestHandler):
    server: _Server

    def _answer(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        path = self.path.split("?", 1)[0]
        with self.server.lock:
            self.server.received.append(Received(self.command, path))
            answer = self.server.answers.get(path)
        if answer is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(answer.status)
        self.send_header("Content-Type", answer.content_type)
        self.send_header("Content-Length", str(len(answer.body)))
        self.end_headers()
        self.wfile.write(answer.body)

    def do_GET(self) -> None:
        self._answer()

    def do_POST(self) -> None:
        self._answer()

    def log_message(self, *_args: Any) -> None:
        return


class Peer:
    """A TLS server for ``PEER_NAME`` on the peer network, recording what it received."""

    def __init__(self, server: _Server) -> None:
        self._server = server
        self.url = f"https://{PEER_NAME}:{server.server_address[1]}"
        #: The authority the peer answers at, ``peer.fora.test:<port>``.
        self.authority = self.url.removeprefix("https://")

    def answer(
        self, path: str, body: bytes, *, status: int = 200, content_type: str = "application/json"
    ) -> None:
        """Answer ``path`` with ``body``; every other path is answered 404."""
        with self._server.lock:
            self._server.answers[path] = _Answer(status, content_type, body)

    def accepted(self) -> int:
        """How many TCP connections the peer accepted, whether or not TLS completed."""
        with self._server.lock:
            return self._server.accepted

    def handshakes(self) -> int:
        """How many TLS handshakes completed."""
        with self._server.lock:
            return self._server.handshakes

    def received(self) -> list[Received]:
        """Every request the peer read, in order."""
        with self._server.lock:
            return list(self._server.received)


def _require_network() -> None:
    if not Path(CA_FILE).is_file():
        pytest.fail(_OUTSIDE)


def trust() -> ssl.SSLContext:
    """The run's test CA, in the form the SDK's trust parameter (``verify=``) takes."""
    _require_network()
    return ssl.create_default_context(cafile=CA_FILE)


def _peer_address() -> str:
    """The address ``PEER_NAME`` resolves to, once the SDK's classifier has passed it."""
    try:
        infos = socket.getaddrinfo(PEER_NAME, None, socket.AF_INET, socket.SOCK_STREAM)
    except OSError as exc:
        pytest.fail(f"{PEER_NAME} does not resolve ({exc}). {_OUTSIDE}")
    address = str(infos[0][4][0])
    if blocked_address(address):
        block = ipaddress.ip_network(f"{address}/24", strict=False)
        pytest.fail(
            f"{PEER_NAME} resolves to {address}, and the SDK's guard refuses it "
            f"(fora_sdk.resolvers.blocked_address): the peer network {block} is not public "
            "address space the guard passes; see STACK_BLOCK in scripts/peer-net.sh"
        )
    return address


@contextlib.contextmanager
def serve() -> Iterator[Peer]:
    """Serve a :class:`Peer` for the length of the ``with`` block, then close it."""
    _require_network()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(_TLS / "leaf.pem"), str(_TLS / "leaf.key"))
    server = _Server((_peer_address(), 0), context)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield Peer(server)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
