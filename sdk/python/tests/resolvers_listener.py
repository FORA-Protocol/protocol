"""The loopback listener every in-process server of the Python suites is served from.

``listen`` builds a server on 127.0.0.1 and a free port that counts the connections it
accepts (``CountingServer``), answering over TLS when asked with the self-signed identity
for 127.0.0.1 that ``tls_loopback`` mints and ``tls_loopback.loopback_client()`` trusts, the
way the Go suites use the client of an ``httptest.NewTLSServer``. ``start`` serves a
server on a daemon thread and ``serve`` does both; a started server is closed by
``close()`` or by leaving its ``with`` block. Split from ``resolvers_harness`` so each
module stays under the file-length limit; it imports nothing from ``fora_sdk``.
"""

from __future__ import annotations

import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from tls_loopback import serve_tls


class CountingServer(ThreadingHTTPServer):
    """A ``ThreadingHTTPServer`` that counts the connections it accepts.

    A refusal before the dial makes no connection at all, so the count, not a request
    count, is what tells a refused fetch from a fetch that reached the server and then
    failed. ``verify_request`` runs once per accepted connection, before any request is
    read. On a server whose listening socket ``serve_tls`` wrapped, it runs after the
    handshake, so a client whose handshake failed is not counted.

    Given a ``context``, the server runs each connection's TLS handshake itself, after
    the count: a client that refuses the server's certificate is then counted in
    ``connections`` and not in ``handshakes``. That is how a test tells a dial that
    reached the server and was refused by TLS from a dial that never happened."""

    connections = 0
    handshakes = 0
    #: The base URL ``listen`` serves the server at, ``http(s)://127.0.0.1:<port>``.
    url = ""

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        *,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(address, handler)
        self.context = context
        self.lock = threading.Lock()

    def verify_request(self, _request: object, _client_address: object) -> bool:
        """The socketserver hook called once per accepted connection: count it, keep it."""
        with self.lock:
            self.connections += 1
        return True

    def get_request(self) -> tuple[Any, Any]:
        """Accept a connection; with a ``context``, wrap it for a handshake run later."""
        raw, address = self.socket.accept()
        if self.context is None:
            return raw, address
        return self.context.wrap_socket(
            raw, server_side=True, do_handshake_on_connect=False
        ), address

    def finish_request(self, request: Any, client_address: Any) -> None:
        """Serve one connection; with a ``context``, complete its handshake first and
        count it, or drop a connection whose handshake failed."""
        if self.context is not None:
            try:
                request.do_handshake()
            except (ssl.SSLError, OSError):
                return
            with self.lock:
                self.handshakes += 1
        super().finish_request(request, client_address)

    def close(self) -> None:
        """Stop serving and close the listening socket."""
        self.shutdown()
        self.server_close()

    def __exit__(self, *_exc: object) -> None:
        self.close()


def start(server: CountingServer) -> CountingServer:
    """Serve ``server`` on a daemon thread, and return it."""
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def listen(handler: type[BaseHTTPRequestHandler], *, tls: bool) -> CountingServer:
    """A server for ``handler`` on 127.0.0.1 and a free port, answering over TLS when
    ``tls`` is set."""
    server = CountingServer(("127.0.0.1", 0), handler)
    if tls:
        serve_tls(server)
    server.url = f"{'https' if tls else 'http'}://127.0.0.1:{server.server_address[1]}"
    return server


def serve(handler: type[BaseHTTPRequestHandler], *, tls: bool) -> CountingServer:
    """``listen`` for ``handler`` and ``start`` the server."""
    return start(listen(handler, tls=tls))
