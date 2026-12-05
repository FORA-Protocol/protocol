"""The counting server under the peers and the ``blocked`` listener."""

from __future__ import annotations

import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from types import TracebackType

_FETCH_TIMEOUT_S = 10.0

#: What the guarded client's address guard says when it refuses to dial 127.0.0.1.
LOOPBACK_REFUSAL = 'refusing to dial "127.0.0.1" (SSRF guard)'


class CountingServer(ThreadingHTTPServer):
    """A ``ThreadingHTTPServer`` that counts the connections it accepts.

    A refusal before the dial makes no connection at all, so the count, not a request
    count, is what tells a refused fetch from a fetch that reached the server and then
    failed. ``verify_request`` runs once per accepted connection, before any request is
    read. On a server whose listening socket ``_serve_tls`` wrapped, it runs after the
    handshake, so a client whose handshake failed is not counted.

    Given a ``context``, the server runs each connection's TLS handshake itself, after
    the count: a client that refuses the server's certificate is then counted in
    ``connections`` and not in ``handshakes``. That is how a test tells a dial that
    reached the server and was refused by TLS from a dial that never happened."""

    connections = 0
    handshakes = 0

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
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Serve on a daemon thread until :meth:`stop`."""
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()

    @property
    def host(self) -> str:
        """The server's authority, ``127.0.0.1:<port>``."""
        return f"127.0.0.1:{self.server_address[1]}"

    @property
    def url(self) -> str:
        """The server's origin: ``https://<host>`` when it answers over TLS,
        ``http://<host>`` otherwise."""
        scheme = "https" if isinstance(self.socket, ssl.SSLSocket) else "http"
        return f"{scheme}://{self.host}"

    def stop(self) -> None:
        """Stop serving, close the listening socket and wait for the serving thread that
        :meth:`start` began."""
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        """Leaving a ``with serve(...)`` block stops the server."""
        self.shutdown()
        super().__exit__(exc_type, exc_val, exc_tb)

    def verify_request(self, *_args: object, **_kwargs: object) -> bool:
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
