"""The loopback servers the suites drive the SDK against."""

from __future__ import annotations

import contextlib
import functools
import ipaddress
import ssl
import tempfile
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import NameOID

if TYPE_CHECKING:
    from collections.abc import Callable

_FETCH_TIMEOUT_S = 10.0

#: What the guarded client's address guard says when it refuses to dial 127.0.0.1.
LOOPBACK_REFUSAL = "refusing to dial '127.0.0.1' (SSRF guard)"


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
    read; on a TLS server it runs after the handshake, so a client whose handshake failed
    is not counted."""

    connections = 0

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
        """Stop serving and close the listening socket."""
        self.shutdown()
        self.server_close()

    def __exit__(self, *_exc: object) -> None:
        """Leaving a ``with serve(...)`` block stops the server."""
        self.stop()

    def verify_request(self, _request: object, _client_address: object) -> bool:
        """The socketserver hook called once per accepted connection: count it, keep it."""
        self.connections += 1
        return True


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
    """
    verify = ssl.create_default_context(cafile=_tls_files()[0])
    return httpx.Client(follow_redirects=True, timeout=_FETCH_TIMEOUT_S, verify=verify)


def serve(handler: type[BaseHTTPRequestHandler], *, tls: bool = False) -> CountingServer:
    """Start a ``CountingServer`` for ``handler`` on 127.0.0.1 and a free port, on a daemon
    thread, answering over TLS when ``tls`` is set. The caller stops it with ``stop()``,
    or by leaving a ``with`` block."""
    server = CountingServer(("127.0.0.1", 0), handler)
    if tls:
        _serve_tls(server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def serve_redirect_chain() -> CountingServer:
    """Start a server, as ``serve`` does, whose ``/<n>`` answers a 302 to ``/<n-1>`` and
    whose ``/0``, or any path that is not a number, answers 200 with ``{}``."""

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            step = self.path.lstrip("/")
            n = int(step) if step.isdigit() else 0
            if n > 0:
                self.send_response(302)
                self.send_header("location", f"/{n - 1}")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_args: object) -> None:
            return

    return serve(_Handler)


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
