"""The loopback servers the suites drive the SDK against, the clients that reach them, and
the system resolver's answer as a test chooses it."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import ipaddress
import socket
import ssl
import tempfile
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import NameOID

if TYPE_CHECKING:
    from collections.abc import Callable

    import pytest

_FETCH_TIMEOUT_S = 10.0

#: Every client :func:`loopback_client` built that the current test has not seen closed.
_OPEN: list[httpx.Client] = []

#: Every client :func:`loopback_async_client` built that the current test has not seen closed.
_OPEN_ASYNC: list[httpx.AsyncClient] = []

#: What the guarded client's address guard says when it refuses to dial 127.0.0.1.
LOOPBACK_REFUSAL = "refusing to dial '127.0.0.1' (SSRF guard)"

_REAL_GETADDRINFO = socket.getaddrinfo

#: An answer that names no address: the resolver returns an empty list.
NO_ADDRESS = "<no address>"

#: No answer: the resolver fails as it does for a name that does not exist.
NO_ANSWER = "<no answer>"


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


def _serve_tls(server: ThreadingHTTPServer) -> None:
    """Make ``server`` answer over TLS with the test identity ``loopback_client()``
    trusts. Call it before the server starts serving."""
    cert_path, key_path = _tls_files()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)


class CountingServer(ThreadingHTTPServer):
    """A ``ThreadingHTTPServer`` that counts the connections it accepts.

    A refusal before the dial makes no connection at all, so the count, not a request
    count, is what tells a refused fetch from a fetch that reached the server and then
    failed. ``verify_request`` runs once per accepted connection, before any request is
    read. On a server whose listening socket ``serve(..., tls=True)`` wrapped, it runs
    after the handshake, so a client whose handshake failed is not counted.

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

    @property
    def host(self) -> str:
        """The server's authority, ``127.0.0.1:<port>``."""
        return f"127.0.0.1:{self.server_address[1]}"

    @property
    def url(self) -> str:
        """The server's origin: ``https://<host>`` when it answers over TLS,
        ``http://<host>`` otherwise."""
        tls = self.context is not None or isinstance(self.socket, ssl.SSLSocket)
        scheme = "https" if tls else "http"
        return f"{scheme}://{self.host}"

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
    """What both loopback clients are built with: redirects followed, the fetch timeout, and
    trust in the certificate a TLS server answers with (``serve(..., tls=True)``)."""
    return {
        "follow_redirects": True,
        "timeout": _FETCH_TIMEOUT_S,
        "verify": ssl.create_default_context(cafile=_tls_files()[0]),
    }


def loopback_client() -> httpx.Client:
    """An UNGUARDED httpx.Client the resolver suites inject to reach the in-process
    origin.

    The origin listens on 127.0.0.1, which the SDK's default SSRF-guarded transport
    refuses to dial (loopback is a reserved target). Mirroring the Go oracle — whose
    httptest suites inject their own client past the guarded default — the
    integration suites inject this plain client via ``http=`` to REACH the private
    test directory. It is the escape hatch: a maintained httpx.Client with no SSRF
    guard, so 127.0.0.1 is reachable. It trusts the certificate a TLS server answers
    with (``serve(..., tls=True)``), the way the Go suites use the client of an
    ``httptest.NewTLSServer``.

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


def start(server: CountingServer) -> CountingServer:
    """Serve ``server`` on a daemon thread, and return it. The caller stops it with
    ``stop()``, or by leaving a ``with`` block."""
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def serve(handler: type[BaseHTTPRequestHandler], *, tls: bool = False) -> CountingServer:
    """Start a ``CountingServer`` for ``handler`` on 127.0.0.1 and a free port, on a daemon
    thread, answering over TLS when ``tls`` is set. The caller stops it with ``stop()``,
    or by leaving a ``with`` block."""
    server = CountingServer(("127.0.0.1", 0), handler)
    if tls:
        _serve_tls(server)
    return start(server)


def serve_responder(
    respond: Callable[[httpx.Request], httpx.Response], *, tls: bool = False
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
            # A client that stops reading at its cap closes the connection mid-body.
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(b"".join(stream))

        def do_GET(self) -> None:
            self._answer()

        def do_POST(self) -> None:
            self._answer()

        def log_message(self, *_args: object) -> None:
            return

    return serve(_Handler, tls=tls)


def answer_dns(monkeypatch: pytest.MonkeyPatch, answers: dict[str, str]) -> list[str]:
    """Make the system resolver (``socket.getaddrinfo``), which the SDK's guard asks for a
    name's addresses, answer each name in ``answers`` with its address, exactly as written
    (an IPv6 zone is kept, which the resolver of some platforms drops from a literal), or
    with :data:`NO_ADDRESS` or :data:`NO_ANSWER`, and resolve every other name for real,
    until the test ends. Nothing in the SDK is replaced. Returns the list of every name
    asked, in order."""
    asked: list[str] = []

    def getaddrinfo(host: Any, port: Any, *args: Any, **kwargs: Any) -> Any:
        asked.append(host)
        address = answers.get(host)
        if address is None:
            return _REAL_GETADDRINFO(host, port, *args, **kwargs)
        if address == NO_ADDRESS:
            return []
        if address == NO_ANSWER:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        if ":" in address:
            return [
                (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port, 0, 0))
            ]
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port))]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return asked
