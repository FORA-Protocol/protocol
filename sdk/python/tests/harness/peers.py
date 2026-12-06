"""The peers of the peer network: live TLS servers a test's SDK client reaches through its
normal guarded path.

The peer suites run in a container on a network of public address space
(``scripts/peer-suites.sh``). The SSRF guard is on, the server speaks real TLS, and no
transport is injected: the one trust parameter of the SDK names the run's test CA. No
address on a developer's machine passes the guard, so a test that needs a peer runs only
inside that container; a fixture that needs one fails anywhere else and says to run
``scripts/peer-suites.sh python``. A test that sends nothing runs anywhere.

The run mounts a test CA and a leaf signed by it at ``/peer-tls``. The leaf names every host
of the cast, and each name resolves, through a hosts entry, to the container's own address.
The harness reads the names from the leaf, so the name it serves and the name the
certificate proves cannot disagree. :func:`start_peer` listens on that address, on a free
port, and checks first that the name resolves to exactly one address and puts that address,
and every other address of its /16, through the SDK's own classifier, ``blocked_address``,
which the guarded transports dial through.
"""

from __future__ import annotations

import ipaddress
import queue
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, Self

import pytest
from cryptography import x509

from fora_sdk import HttpRequest
from fora_sdk.resolvers import blocked_address
from fora_sdk.server_verify import verify_request_server

from .answers import Answer, Request
from .corpus import peer_network
from .loopback import CountingServer
from .quiet_log import QuietLog
from .replay import MemoryReplayStore

if TYPE_CHECKING:
    from collections.abc import Mapping

    from fora_sdk.httpsig import VerifiedRequest
    from fora_sdk.keyresolver import KeyResolver
    from fora_sdk.server_verify import ReplayStore

TLS_DIR = Path("/peer-tls")

#: The run's test CA certificate, PEM.
CA_FILE = str(TLS_DIR / "ca.pem")

#: A directory holding the run's test CA under the name OpenSSL looks a root up by, which
#: ``scripts/peer-suites.sh`` writes with ``openssl rehash``.
CA_PATH = str(TLS_DIR / "capath")

_LEAF_FILE = TLS_DIR / "leaf.pem"
_KEY_FILE = TLS_DIR / "leaf.key"

#: The domain the cast is served under, from ``sdk/parity/peer-network.json``.
CAST_DOMAIN = str(peer_network()["domain"])


@dataclass(frozen=True)
class ReservedName:
    """A name of the run's hosts file that maps to a reserved address, with no peer there:
    ``name`` is its full DNS name, ``address`` where the hosts file sends it and ``label``
    what range the address is in."""

    name: str
    address: str
    label: str


#: The reserved names, written once in ``sdk/parity/peer-network.json``.
RESERVED_NAMES = [
    ReservedName(f"{r['name']}.{CAST_DOMAIN}", r["address"], r["label"])
    for r in peer_network()["reserved"]
]


def resolves_to(name: str) -> list[str]:
    """The addresses ``name`` resolves to in the run's hosts file."""
    infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


#: Ends every failure that means the test process is not where, or not how,
#: ``scripts/peer-suites.sh`` runs it.
OUTSIDE = (
    "a test that sends a request runs only on the peer network; run scripts/peer-suites.sh python"
)

#: A handler's answer: what a route returns for a request.
Handler = Callable[[Request], Answer]


#: What the ``peers`` fixture gives: ``peers("exchange-a")`` serves a started peer.
PeerFactory = Callable[..., Any]


def trust_roots(directory: str = CA_PATH) -> ssl.SSLContext:
    """A client context whose only roots are the ``capath`` directory ``directory``. OpenSSL
    reads such a directory only when a handshake looks a root up, so the context holds no
    certificate when it is built; one that does would not test that layout, and fails here."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(capath=directory)
    loaded = context.cert_store_stats()["x509"]
    if loaded != 0:
        pytest.fail(f"a context over {directory} holds {loaded} certificates before a handshake")
    return context


def leaf_names() -> list[str]:
    """The DNS names of the run's leaf. A leaf that also names an IP address is refused: a
    leg that checked the certificate against the address it dialled instead of the name it
    was given would then pass."""
    if not _LEAF_FILE.is_file():
        pytest.fail(f"{_LEAF_FILE} is missing: {OUTSIDE}")
    leaf = x509.load_pem_x509_certificate(_LEAF_FILE.read_bytes())
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    names = san.get_values_for_type(x509.DNSName)
    addresses = san.get_values_for_type(x509.IPAddress)
    if not names or addresses:
        pytest.fail(f"{_LEAF_FILE} names DNS {names} and IP {addresses}, want DNS names, no IP")
    return names


def host_name(cast: str) -> str:
    """The DNS name the cast member ``cast`` is served under, ``<cast>.fora.test``. The run's
    leaf must name it: a member it does not name is a failure, not another member's host."""
    names = leaf_names()
    wanted = f"{cast}.{CAST_DOMAIN}"
    if wanted not in names:
        pytest.fail(f"{_LEAF_FILE} names {names}, not {wanted}: {OUTSIDE}")
    return wanted


def guarded_peer_address(name: str) -> str:
    """The one address ``name`` resolves to, once the SDK's classifier has passed it and
    every other address of its /16: a change of the SDK's blocked ranges that reaches any
    address the peer network can hand out then fails every run, not only the run whose
    /24 it happens to cover."""
    try:
        addresses = resolves_to(name)
    except OSError as exc:
        pytest.fail(f"{name} does not resolve ({exc}); {OUTSIDE}")
    if len(addresses) != 1 or not isinstance(
        ipaddress.ip_address(addresses[0]), ipaddress.IPv4Address
    ):
        pytest.fail(f"{name} resolves to {addresses}, want the container's one IPv4 address")
    address = addresses[0]
    block = ipaddress.ip_network(f"{address}/16", strict=False)
    refused = next((a for a in [ipaddress.ip_address(address), *block] if blocked_address(a)), None)
    if refused is not None:
        pytest.fail(
            f"{name} resolves to {address}, and the SDK's guard refuses {refused} "
            f"(fora_sdk.resolvers.blocked_address): the peer network's block {block} is not "
            "public address space the guard passes; see STACK_BLOCK in scripts/peer-net.sh"
        )
    return address


def server_verdict(
    method: str,
    url: str,
    body: bytes,
    headers: Mapping[str, str],
    keys: tuple[KeyResolver, ReplayStore],
) -> VerifiedRequest:
    """``verify_request_server`` on one received request, its header names lowercased,
    at the wall clock. ``keys`` is the key resolver and the replay store the peer verifies
    with."""
    resolver, replay_store = keys
    return verify_request_server(
        HttpRequest(
            method=method, url=url, body=body, headers={k.lower(): v for k, v in headers.items()}
        ),
        resolver=resolver,
        replay_store=replay_store,
        now=int(time.time()),
    )


def unauthenticated(reason: str | None, **members: Any) -> dict[str, Any]:
    """The 401 envelope an Exchange answers a request that did not verify with: ``reason``,
    or ``signature`` when it names none, as its message, and ``members`` beside it."""
    return {"code": "unauthenticated", "message": reason or "signature", **members}


def _wait_forever(stop: threading.Event) -> None:
    stop.wait()


@dataclass
class Gate:
    """Holds each request for one path until ``opened`` is set; each held request first
    puts one item on ``arrived``."""

    opened: threading.Event = field(default_factory=threading.Event)
    arrived: queue.Queue[bool] = field(default_factory=queue.Queue)


class _Table:
    """What a peer answers, and what it recorded, shared with its handler threads."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.gates: dict[str, Gate] = {}
        self.requests: list[Request] = []
        self.default: Answer | Handler | None = None
        self.routes: dict[str, Answer | Handler] = {}
        self.resolver: KeyResolver | None = None
        #: The replay store of a peer that verifies: it keeps every nonce it accepted.
        self.replay = MemoryReplayStore()
        self.stopped = threading.Event()
        #: What a route or answer function raised, in order: the server thread answers 500
        #: and keeps it here for the test's teardown to re-raise.
        self.failures: list[Exception] = []

    def answer_to(self, request: Request) -> Answer:
        """Record ``request`` and decide its answer: hold it at its gate, verify it when the
        peer verifies, then take the route of its path or the default."""
        with self.lock:
            self.requests.append(request)
            gate = self.gates.get(request.path)
        if gate is not None:
            gate.arrived.put(True)
            gate.opened.wait()
        if self.resolver is not None:
            request.verdict = server_verdict(
                request.method,
                request.url,
                request.body,
                dict(request.headers),
                (self.resolver, self.replay),
            )
            if not request.verdict.valid:
                return Answer.json(unauthenticated(request.verdict.reason), status=401)
        with self.lock:
            chosen = self.routes.get(request.path, self.default)
        if chosen is None:
            return Answer.bytes(status=404)
        return chosen if isinstance(chosen, Answer) else chosen(request)


def _write(handler: BaseHTTPRequestHandler, answer: Answer, stopped: threading.Event) -> None:
    """Send ``answer`` on ``handler``'s connection."""
    if answer.behavior == "reset":
        handler.close_connection = True
        return
    handler.send_response(answer.status)
    names = {name.lower() for name, _ in answer.headers}
    for name, value in answer.headers:
        handler.send_header(name, value)
    if answer.behavior == "stall":
        handler.end_headers()
        handler.wfile.write(answer.body)
        handler.wfile.flush()
        _wait_forever(stopped)
        return
    if answer.behavior == "trickle":
        handler.end_headers()
        _trickle(handler, stopped)
        return
    if "content-length" not in names:
        handler.send_header("content-length", str(len(answer.body)))
    handler.end_headers()
    handler.wfile.write(answer.body)


#: How long a ``trickle`` answer keeps sending, so a read that is never cut ends the test.
_TRICKLE_MAX_S = 40.0


def _trickle(handler: BaseHTTPRequestHandler, stopped: threading.Event) -> None:
    """Write one space a second until the peer stops or ``_TRICKLE_MAX_S`` has passed."""
    end = time.monotonic() + _TRICKLE_MAX_S
    while time.monotonic() < end:
        handler.wfile.write(b" ")
        handler.wfile.flush()
        if stopped.wait(1.0):
            return


def _answer_or_500(table: _Table, request: Request) -> Answer:
    """What the peer answers ``request``: a route or answer function that raises is kept in
    ``table.failures``, where the teardown re-raises it, and the client sees a 500."""
    try:
        return table.answer_to(request)
    except Exception as exc:
        with table.lock:
            table.failures.append(exc)
        return Answer.bytes(status=500)


def _handler(
    table: _Table, fallback_host: Callable[[], str], scheme: str = "https", keep_alive: bool = False
) -> type[BaseHTTPRequestHandler]:
    class Handler(QuietLog, BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1" if keep_alive else "HTTP/1.0"

        def _serve(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            path, _, query = self.path.partition("?")
            request = Request(
                method=self.command,
                path=path,
                query=query,
                headers=[(k.lower(), v) for k, v in self.headers.items()],
                body=self.rfile.read(length) if length else b"",
                url=f"{scheme}://{self.headers.get('host', fallback_host())}{self.path}",
            )
            try:
                _write(self, _answer_or_500(table, request), table.stopped)
            except (BrokenPipeError, ConnectionResetError):
                # A client that stops reading at its cap closes the connection mid-body.
                return

        def do_GET(self) -> None:
            self._serve()

        def do_POST(self) -> None:
            self._serve()

        def do_PUT(self) -> None:
            self._serve()

        def do_DELETE(self) -> None:
            self._serve()

        def do_HEAD(self) -> None:
            self._serve()

    return Handler


class Target(Protocol):
    """Where a leg of the SDK is pointed: the authority it is given as a bare host and the
    https URL it is given as a URL. A :class:`Peer` is one, and so is a :class:`Blocked`
    target seen as one by :func:`blocked_target`."""

    @property
    def host(self) -> str: ...

    @property
    def url(self) -> str: ...


class Peer:
    """A TLS server on the peer network, at ``<name>.fora.test``.

    It answers every path with one :class:`Answer` (:meth:`answer`) and a path of its own
    with another (:meth:`route`), 404 with no body where neither is set, and records every
    request it receives in ``requests``. A subclass that sets ``tls`` to false serves plain
    http at the same address, for a test of a client that must never fall back to it."""

    #: Whether the peer answers over TLS.
    tls = True
    #: Whether the peer keeps a connection open for the next request (HTTP/1.1), so a client
    #: with a connection pool reuses it. By default it closes after each answer.
    keep_alive = False

    def __init__(self, cast: str = "peer") -> None:
        self.cast = cast
        #: The name the peer is served under: a DNS name of the run's leaf.
        self.name = host_name(cast)
        scheme = "https" if self.tls else "http"
        context: ssl.SSLContext | None = None
        if self.tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(_LEAF_FILE), str(_KEY_FILE))
        self._table = _Table()
        self._server = CountingServer(
            (guarded_peer_address(self.name), 0),
            _handler(self._table, lambda: self.host, scheme, self.keep_alive),
            context=context,
        )
        #: The authority the peer answers at, ``<name>:<port>``.
        self.host = f"{self.name}:{self._server.server_address[1]}"
        self.url = f"{scheme}://{self.host}"
        self._server.start()

    @property
    def trust(self) -> ssl.SSLContext:
        """The run's test CA, in the form the SDK's trust parameter (``verify=``) takes."""
        return ssl.create_default_context(cafile=CA_FILE)

    @property
    def capath_trust(self) -> ssl.SSLContext:
        """The run's test CA as the roots of a ``capath`` directory (``CA_PATH``), the
        layout many Linux systems keep their roots in."""
        return trust_roots(CA_PATH)

    def url_for(self, path: str) -> str:
        """The URL of ``path`` on this peer."""
        return f"{self.url}{path}"

    def answer(self, answer: Answer | Handler) -> Self:
        """Answer every path without a route of its own with ``answer``, or with what a
        function of the request returns. Returns the peer, so calls chain."""
        with self._table.lock:
            self._table.default = answer
        return self

    def route(self, path: str, answer: Answer | Handler) -> Self:
        """Answer ``path`` with ``answer``, or with what a function of the request returns.
        Returns the peer, so calls chain."""
        with self._table.lock:
            self._table.routes[path] = answer
        return self

    def hold(self, path: str) -> Gate:
        """Hold each request for ``path`` on the returned gate until it opens."""
        gate = Gate()
        with self._table.lock:
            self._table.gates[path] = gate
        return gate

    def hits(self, path: str) -> int:
        """How many requests for ``path`` the peer received."""
        return sum(1 for request in self.requests if request.path == path)

    def verify_with(self, resolver: KeyResolver) -> Self:
        """Verify each request with the SDK's server-side verifier, resolving keys with
        ``resolver``, before it is answered: a request that does not verify is answered
        401, and the verdict is kept on the :class:`Request`. Returns the peer, so calls
        chain."""
        self._table.resolver = resolver
        return self

    @property
    def failures(self) -> list[Exception]:
        """What this peer's route and answer functions raised, in order. The ``peers``
        fixture re-raises the first when the test ends."""
        with self._table.lock:
            return list(self._table.failures)

    def take_failures(self) -> list[Exception]:
        """What this peer's route and answer functions raised, emptied: a test that makes
        one raise on purpose takes it, so the teardown has none to re-raise."""
        with self._table.lock:
            taken, self._table.failures = self._table.failures, []
        return taken

    @property
    def requests(self) -> list[Request]:
        """Every request received, in order."""
        with self._table.lock:
            return list(self._table.requests)

    def only(self) -> Request:
        """The single request received; fails the test on any other count."""
        received = self.requests
        assert len(received) == 1, f"expected exactly one request, saw {len(received)}"
        return received[0]

    @property
    def connections(self) -> int:
        """How many TCP connections the peer accepted, whether or not TLS completed."""
        with self._server.lock:
            return self._server.connections

    @property
    def handshakes(self) -> int:
        """How many TLS handshakes completed."""
        with self._server.lock:
            return self._server.handshakes

    def close(self) -> None:
        """Stop serving: release the connections a ``stall`` answer holds and open every
        gate :meth:`hold` made, then close the listener."""
        self._table.stopped.set()
        with self._table.lock:
            gates = list(self._table.gates.values())
        for gate in gates:
            gate.opened.set()
        self._server.stop()
