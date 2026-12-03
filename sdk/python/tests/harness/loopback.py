"""The loopback servers the suites drive the SDK against, and the clients that reach them."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import ipaddress
import ssl
import tempfile
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any, Generic, TypeVar

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import NameOID

if TYPE_CHECKING:
    import socketserver
    from collections.abc import Callable

_FETCH_TIMEOUT_S = 10.0

#: Every client :func:`loopback_client` built that the current test has not seen closed.
_OPEN: list[httpx.Client] = []

#: Every client :func:`loopback_async_client` built that the current test has not seen closed.
_OPEN_ASYNC: list[httpx.AsyncClient] = []

#: What the guarded client's address guard says when it refuses to dial 127.0.0.1.
LOOPBACK_REFUSAL = "refusing to dial '127.0.0.1' (SSRF guard)"

#: Where ``serve`` listens unless told otherwise: 127.0.0.1, on a free port.
LOOPBACK_ADDRESS = ("127.0.0.1", 0)

#: How a served server answers: ``False`` in plaintext, ``True`` over TLS with the test
#: identity ``loopback_client()`` trusts, a server context over TLS with its own identity.
Tls = bool | ssl.SSLContext


@functools.cache
def _tls_files() -> tuple[str, str]:
    """The certificate and key files of the self-signed TLS identity every
    ``serve(..., tls=True)`` server answers with: one P-256 certificate for 127.0.0.1 and
    localhost, minted once per test run and trusted by ``loopback_client()``."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fora-sdk test origin")])
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.DNSName("localhost"),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    tmp = Path(tempfile.mkdtemp(prefix="fora-sdk-tls-"))
    cert_path, key_path = tmp / "cert.pem", tmp / "key.pem"
    cert_path.write_bytes(cert.public_bytes(Encoding.PEM))
    key_path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return str(cert_path), str(key_path)


def server_context(cert_file: str, key_file: str) -> ssl.SSLContext:
    """A server context that answers with the certificate chain in ``cert_file`` and its
    private key in ``key_file``, for ``serve(..., tls=...)``."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    return context


#: What a call run while a server counts its connections returned.
Result = TypeVar("Result")


@dataclass(frozen=True)
class Counted(Generic[Result]):
    """What a call returned, and how many connections a server accepted while it ran."""

    result: Result
    connections: int


class CountingServer(ThreadingHTTPServer):
    """A ``ThreadingHTTPServer`` that counts the connections it accepts.

    A refusal before the dial makes no connection at all, so the count, not a request
    count, is what tells a refused fetch from a fetch that reached the server and then
    failed. ``verify_request`` runs once per accepted connection, before any request is
    read.

    Given a ``context``, the server answers over TLS: it runs each connection's handshake
    itself, after the count, and counts the handshakes that complete. A client that
    refuses the server's certificate is then counted in ``connections`` and not in
    ``handshakes``. That is how a test tells a dial that reached the server and was
    refused by TLS from a dial that never happened."""

    connections = 0
    handshakes = 0

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[socketserver.BaseRequestHandler],
        *,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(address, handler)
        self.context = context
        self.lock = threading.Lock()
        self._address = address[0]

    @property
    def host(self) -> str:
        """The server's authority, ``<address>:<port>``."""
        return f"{self._address}:{self.server_address[1]}"

    @property
    def url(self) -> str:
        """The server's origin: ``https://<host>`` when it answers over TLS,
        ``http://<host>`` otherwise."""
        scheme = "https" if self.context is not None else "http"
        return f"{scheme}://{self.host}"

    def counting(self, call: Callable[[], Result]) -> Counted[Result]:
        """Run ``call`` and return what it returned with the connections the server
        accepted while it ran."""
        before = self.connections
        result = call()
        return Counted(result, self.connections - before)

    def stop(self) -> None:
        """Stop serving and close the listening socket."""
        self.shutdown()
        self.server_close()

    def __exit__(self, *_exc: object) -> None:
        """Leaving a ``with serve(...)`` block stops the server."""
        self.stop()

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


def _loopback_settings() -> dict[str, Any]:
    """What both loopback clients are built with: redirects followed, the fetch timeout,
    trust in the certificate a TLS server answers with (``serve(..., tls=True)``), and
    nothing from the environment (``trust_env=False``), as every client the SDK builds. A
    client built with no transport of its own and ``trust_env`` left on would send its
    127.0.0.1 requests to the proxy a developer's shell names (``SSRF_ENV``), and read
    ``SSL_CERT_FILE`` and ``.netrc``."""
    return {
        "follow_redirects": True,
        "timeout": _FETCH_TIMEOUT_S,
        "verify": ssl.create_default_context(cafile=_tls_files()[0]),
        "trust_env": False,
    }


def loopback_client() -> httpx.Client:
    """An UNGUARDED httpx.Client that suites written before the guard rule inject to reach
    the in-process origin; a test-only loopback client, not a deployment path.

    The origin listens on 127.0.0.1, which the SDK's default SSRF-guarded transport
    refuses to dial (loopback is a reserved target), so those suites inject this plain
    client via ``http=``, as the Go oracle's older suites inject ``tlsloopback.Client``. No
    new test may: a test that needs a live peer is a peer test (``harness/peernet.py``),
    as AGENTS.md says under "Our tests never supply a client to get past the guard". It
    trusts the certificate a TLS server answers with (``serve(..., tls=True)``), the way the
    Go suites use the client of an ``httptest.NewTLSServer``.

    A test may close the client itself; one it leaves open is closed when the test ends
    (:func:`close_loopback_clients`, which ``conftest`` calls after every test), so a client
    built inline, as an argument, is never left open.
    """
    client = httpx.Client(**_loopback_settings())
    _OPEN.append(client)
    return client


def close_loopback_clients() -> None:
    """Close every client :func:`loopback_client` and :func:`loopback_async_client` built
    since the last call; an async one in an event loop of its own."""
    while _OPEN:
        _OPEN.pop().close()
    while _OPEN_ASYNC:
        asyncio.run(_OPEN_ASYNC.pop().aclose())


def loopback_async_client() -> httpx.AsyncClient:
    """The async twin of :func:`loopback_client`, for the async client faces, built from the
    same settings, and closed when the test ends as that one is."""
    client = httpx.AsyncClient(**_loopback_settings())
    _OPEN_ASYNC.append(client)
    return client


class LoopbackTransports:
    """The loopback clients as a client face is built over them (``Face.build``):
    :func:`loopback_client` for the sync face, :func:`loopback_async_client` for the async."""

    def sync(self) -> httpx.Client:
        return loopback_client()

    def async_(self) -> httpx.AsyncClient:
        return loopback_async_client()


#: The loopback clients, for ``Face.build`` and the helpers built on it.
LOOPBACK = LoopbackTransports()


def serve(
    handler: type[socketserver.BaseRequestHandler],
    *,
    tls: Tls = False,
    address: tuple[str, int] = LOOPBACK_ADDRESS,
) -> CountingServer:
    """Start a ``CountingServer`` for ``handler`` at ``address``, by default 127.0.0.1 on a
    free port, on a daemon thread, answering as ``tls`` says. The caller stops it with
    ``stop()``, or by leaving a ``with`` block."""
    if isinstance(tls, ssl.SSLContext):
        context: ssl.SSLContext | None = tls
    else:
        context = server_context(*_tls_files()) if tls else None
    server = CountingServer(address, handler, context=context)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def serve_responder(
    respond: Callable[[httpx.Request], httpx.Response],
    *,
    tls: Tls = False,
    address: tuple[str, int] = LOOPBACK_ADDRESS,
) -> CountingServer:
    """Start a server, as ``serve`` does, that hands each request to ``respond`` as an
    ``httpx.Request`` and sends back the ``httpx.Response`` it returns, body as given."""

    class _Handler(BaseHTTPRequestHandler):
        server: CountingServer

        def _answer(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            request = httpx.Request(
                self.command,
                self.server.url + self.path,
                headers=list(self.headers.items()),
                content=self.rfile.read(length),
            )
            response = respond(request)
            self.send_response(response.status_code)
            for name, value in response.headers.multi_items():
                self.send_header(name, value)
            self.end_headers()
            stream = response.stream
            assert isinstance(stream, httpx.SyncByteStream)
            # Each chunk goes out as the stream yields it, so a body the stream trickles
            # arrives as a trickle. A client that stops reading at its cap closes the
            # connection mid-body.
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                for chunk in stream:
                    self.wfile.write(chunk)
                    self.wfile.flush()

        def do_GET(self) -> None:
            self._answer()

        def do_POST(self) -> None:
            self._answer()

        def log_message(self, *_args: object) -> None:
            return

    return serve(_Handler, tls=tls, address=address)
