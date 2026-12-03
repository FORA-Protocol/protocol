"""The live TLS peer of the peer suites, on the network ``scripts/peer-suites.sh`` builds.

A peer test reaches a real server through the SDK's normal guarded path: the SSRF guard
on, real TLS, no injected transport. No address on a developer's machine passes the
guard, so these tests run only inside the peer-suite container, whose own address is
public address space. That run mounts a test CA and a leaf signed by it at
``/peer-tls``, and the one DNS name the leaf carries resolves, through a hosts entry, to
the container's own address. The harness reads the name from the leaf, so the name it
serves and the name the certificate proves cannot disagree.

``serve()`` listens on that address, on a free port, with the leaf, and yields a
:class:`Peer` whose ``url`` is ``https://<name>:<port>``, answering each request with what
``answer`` writes, given the request and the peer itself, 404 by default. ``serve(tls=False)``
is the same peer in plaintext, on the same address, recording the same way, its ``url``
``http://<name>:<port>``: the first hop of a redirect that starts in plaintext. Before it serves
it checks that the name resolves to exactly one address and puts that address, and every
other address of its /16, through the SDK's own classifier, ``blocked_address``, which the
guarded transports dial through. ``Peer.trust()`` is the test CA as the SDK's trust parameter
takes it, an ``ssl.SSLContext`` for ``verify=``, and ``Peer.capath_trust()`` is the same CA
as the roots of a ``capath`` directory. Outside the peer network ``serve()``
fails, and says to run ``scripts/peer-suites.sh python``.

``trust_tests()`` writes the two private-CA cases of a list of legs. A peer test module
sets ``pytestmark = pytest.mark.peer``; ``sdk/python/pyproject.toml`` deselects the marker
by default, and ``peer-suites.sh`` selects it with ``-m peer``.
"""

from __future__ import annotations

import contextlib
import functools
import ipaddress
import json
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

import httpx
import pytest
from cryptography import x509

from fora_sdk.resolvers import blocked_address

from .loopback import CountingServer, start
from .origin import caused_by

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

_TLS = Path("/peer-tls")

#: The run's test CA certificate, PEM.
CA_FILE = str(_TLS / "ca.pem")

#: A directory holding the run's test CA under the name OpenSSL looks a root up by, which
#: ``scripts/peer-suites.sh`` writes with ``openssl rehash``.
CA_PATH = str(_TLS / "capath")

_LEAF_FILE = _TLS / "leaf.pem"
_KEY_FILE = _TLS / "leaf.key"

#: Ends every failure that means the test process is not where, or not how,
#: ``scripts/peer-suites.sh`` runs it.
_OUTSIDE = (
    "the peer tests run only on the peer network; run them with scripts/peer-suites.sh python"
)

#: OpenSSL's verify code for a certificate whose issuer is in no trusted store: the peer
#: serves its leaf alone, so a client that does not trust the run's CA stops there.
UNTRUSTED_ISSUER = 20

Verify = ssl.SSLContext | None


#: What a path-keyed answer returns for a request: a status and the headers sent with
#: it, before an empty body.
Answer = tuple[int, dict[str, str]]


def by_path(
    answer: Callable[[str, Peer], Answer],
) -> Callable[[BaseHTTPRequestHandler, Peer], None]:
    """An answer for ``serve`` from one that needs only the request's path and the peer: the
    status and headers it returns, with an empty body."""

    def write(handler: BaseHTTPRequestHandler, peer: Peer) -> None:
        status, headers = answer(handler.path.split("?", 1)[0], peer)
        handler.send_response(status)
        for name, value in headers.items():
            handler.send_header(name, value)
        handler.send_header("Content-Length", "0")
        handler.end_headers()

    return write


class _State:
    """The path of every request the peer received, shared with its handler threads."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.paths: list[str] = []


#: The peer's default answer: an empty 404.
not_found = by_path(lambda _path, _peer: (404, {}))


def _handler(
    state: _State, peer: Peer, answer: Callable[[BaseHTTPRequestHandler, Peer], None]
) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            with state.lock:
                state.paths.append(self.path.split("?", 1)[0])
            answer(self, peer)

        def do_GET(self) -> None:
            self._answer()

        def do_POST(self) -> None:
            self._answer()

        def log_message(self, *_args: Any) -> None:
            return

    return Handler


class Peer:
    """A server for the leaf's name on the peer network, over TLS unless ``serve`` was
    given ``tls=False``, recording the path of every request it received and answering each
    404 unless the test gave ``serve`` an answer of its own: enough for a leg whose verdict
    is whether its request arrived."""

    def __init__(self, name: str, server: CountingServer, state: _State) -> None:
        self._server = server
        self._state = state
        #: The name the peer is served under: the one DNS name of the run's leaf.
        self.name = name
        #: The host and port the peer answers at, ``<name>:<port>``.
        self.host = f"{name}:{server.server_address[1]}"
        #: ``https://<host>``, or ``http://<host>`` for a peer served in plaintext.
        self.url = f"{'https' if server.context is not None else 'http'}://{self.host}"

    def trust(self) -> ssl.SSLContext:
        """The run's test CA, in the form the SDK's trust parameter (``verify=``) takes."""
        return ssl.create_default_context(cafile=CA_FILE)

    def capath_trust(self) -> ssl.SSLContext:
        """The run's test CA as the roots of a ``capath`` directory (``CA_PATH``), the
        layout many Linux systems keep their roots in. OpenSSL reads such a directory only
        when a handshake looks a root up, so the context holds no certificate until then."""
        return capath_context(CA_PATH)

    def accepted(self) -> int:
        """How many TCP connections the peer accepted, whether or not TLS completed."""
        with self._server.lock:
            return self._server.connections

    def handshakes(self) -> int:
        """How many TLS handshakes completed: none on a peer served in plaintext."""
        with self._server.lock:
            return self._server.handshakes

    def paths(self) -> list[str]:
        """The path of every request the peer read, in order."""
        with self._state.lock:
            return list(self._state.paths)


def _leaf_name() -> str:
    """The one DNS name of the run's leaf. A leaf that also names an IP address is
    refused: a leg that checked the certificate against the address it dialled instead of
    the name it was given would then pass."""
    leaf = x509.load_pem_x509_certificate(_LEAF_FILE.read_bytes())
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    names = san.get_values_for_type(x509.DNSName)
    addresses = san.get_values_for_type(x509.IPAddress)
    if len(names) != 1 or addresses:
        pytest.fail(f"{_LEAF_FILE} names DNS {names} and IP {addresses}, want one DNS name, no IP")
    return names[0]


def _guarded_peer_address(name: str) -> str:
    """The one address ``name`` resolves to, once the SDK's classifier has passed it and
    every other address of its /16: a change of the SDK's blocked ranges that reaches any
    address the peer network can hand out then fails every run, not only the run whose
    /24 it happens to cover."""
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        pytest.fail(f"{name} does not resolve ({exc}); {_OUTSIDE}")
    addresses = sorted({str(info[4][0]) for info in infos})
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


@contextlib.contextmanager
def serve(
    answer: Callable[[BaseHTTPRequestHandler, Peer], None] = not_found,
    *,
    tls: bool = True,
) -> Iterator[Peer]:
    """Serve a :class:`Peer` for the length of the ``with`` block, then close it. The peer
    records each request's path, then ``answer`` writes the response, given the request's
    handler and the peer: an empty 404 unless a test passes its own. It answers over TLS
    with the run's leaf, or in plaintext when ``tls`` is False."""
    if not Path(CA_FILE).is_file():
        pytest.fail(f"{CA_FILE} is missing: {_OUTSIDE}")
    name = _leaf_name()
    context = None
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(_LEAF_FILE), str(_KEY_FILE))
    state = _State()
    server = CountingServer(
        (_guarded_peer_address(name), 0), BaseHTTPRequestHandler, context=context
    )
    peer = Peer(name, server, state)
    # The server is bound but serves nothing until start(), so its handler, which hands each
    # request the peer, is in place before any request arrives.
    server.RequestHandlerClass = _handler(state, peer, answer)
    with start(server):
        yield peer


class _Proxy:
    """A listener on the address the proxy variables name, the harness's counting server,
    which counts every connection it accepts. Its one expected connection is the canary's
    (``canary``); no leg the SDK builds takes a proxy from the environment, so no leg may add
    to the count (``unused``). It lives as long as the process."""

    def __init__(self, address: tuple[str, int], variables: list[str]) -> None:
        self._server = start(CountingServer(address, BaseHTTPRequestHandler))
        self.address = f"{address[0]}:{address[1]}"
        #: The proxy variables ``scripts/peer-suites.sh`` sets to ``address``.
        self.variables = variables

    def connections(self) -> int:
        """How many connections the listener accepted."""
        with self._server.lock:
            return self._server.connections

    def canary(self, name: str) -> str | None:
        """The positive control of every proxy check: one request for ``name`` through a
        client that takes its proxy from the environment (``httpx.Client(trust_env=True)``),
        which the listener must count within a few seconds; otherwise the failure, which
        names the cause. The listener forwards nothing, so the request itself fails; only
        the count matters. Without it, a test process run without the proxy variables, or
        with a ``NO_PROXY`` that exempts the peer, would see no connection from any leg and
        pass every proxy check whatever the SDK did. The harness still reads no
        environment: the client does, as a leg that took a proxy would."""
        error: Exception | None = None
        try:
            with httpx.Client(trust_env=True, timeout=10) as client:
                client.get(f"https://{name}/")
        except httpx.HTTPError as exc:
            error = exc
        deadline = time.monotonic() + 5
        while self.connections() == 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        if self.connections() > 0:
            return None
        return (
            "a client that takes its proxy from the environment (httpx, trust_env=True) never "
            f"connected to the proxy listener at {self.address} (its request ended in {error!r}): "
            f"the test process must have {', '.join(self.variables)} set to "
            f"http://{self.address} and no NO_PROXY that exempts {name}; {_OUTSIDE}"
        )

    def unused(self, run: Callable[[], Outcome]) -> Outcome:
        """Run ``run`` and fail the test if the listener accepted a connection meanwhile;
        otherwise return what ``run`` returned."""
        before = self.connections()
        outcome = run()
        assert self.connections() == before, (
            f"the leg used the proxy at {self.address}, which {self.variables} name: {outcome!r}"
        )
        return outcome


def _proxy() -> _Proxy:
    """The process's proxy listener, started on first use: on the peer's own address, at
    the port ``/peer-tls/proxy.json`` gives, and checked by its canary before any leg runs.
    ``scripts/peer-suites.sh`` writes that file, the channel the leaf and the test CA come
    through, and sets every proxy variable it names to that address on the test process;
    the harness reads no environment. httpx reads those variables when a client leaves
    ``trust_env`` on, which no client the SDK builds does."""
    proxy, failure = _checked_proxy()
    if failure is not None:
        pytest.fail(failure)
    return proxy


@functools.cache
def _checked_proxy() -> tuple[_Proxy, str | None]:
    """The listener and its canary's failure, if any, kept for the process: a later test
    fails with the same failure at once, instead of binding the port again."""
    try:
        contract = json.loads((_TLS / "proxy.json").read_text())
        port, variables = int(contract["port"]), list(contract["variables"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        pytest.fail(f"no proxy contract at {_TLS / 'proxy.json'} ({exc}); {_OUTSIDE}")
    if port <= 0 or not variables:
        pytest.fail(f"{_TLS / 'proxy.json'} gives port {port} and {variables}, want both")
    name = _leaf_name()
    proxy = _Proxy((_guarded_peer_address(name), port), variables)
    return proxy, proxy.canary(name)


class Target(Protocol):
    """What a leg is driven at: the peer in the peer suite, or an in-process target."""

    @property
    def host(self) -> str:
        """The authority a bare-host face takes, ``<name>:<port>``."""
        ...

    @property
    def url(self) -> str:
        """``https://<host>``."""
        ...


def capath_context(directory: str) -> ssl.SSLContext:
    """A client context whose only roots are the ``capath`` directory ``directory``. OpenSSL
    reads such a directory only when a handshake looks a root up, so the context holds no
    certificate when it is built; one that does would not test that layout, and fails here."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(capath=directory)
    loaded = context.cert_store_stats()["x509"]
    if loaded != 0:
        pytest.fail(f"a context over {directory} holds {loaded} certificates before a handshake")
    return context


@dataclass(frozen=True)
class Leg:
    """One leg the SDK builds, as the private-CA cases (``trust_tests``) and the in-process
    trust cases drive it. Every such leg is listed once, in ``trust_legs.LEGS``.

    ``drive`` drives the leg at a target through the public API, with a trust parameter;
    ``path`` is the path of a request it sends. A soft leg answers a failed read with
    ``None`` instead of an exception (an offer-directory fetch contains every failure that
    way), so its refusal is observed at the peer alone. An unguarded leg is one the SDK
    builds without the SSRF guard, by design: the client's home leg, to the base URL the
    caller configured, and the key resolver for a fixed, operator-chosen JWKS URL. Such a
    leg dials a loopback target, so an in-process case that observes the guard's refusal
    observes the dial instead."""

    name: str
    drive: Callable[[Target, Verify], object]
    path: str
    soft: bool = False
    unguarded: bool = False


@dataclass(frozen=True)
class Outcome:
    """What driving a leg came to: the value it returned, or what it raised."""

    value: object = None
    raised: BaseException | None = None


def drive(leg: Leg, target: Target, verify: Verify) -> Outcome:
    """Drive ``leg`` at ``target`` with ``verify`` as its trust parameter."""
    try:
        return Outcome(value=leg.drive(target, verify))
    except Exception as exc:  # the verdict is read from the peer and the chain
        return Outcome(raised=exc)


def certificate_refused(exc: BaseException | None) -> bool:
    """Whether ``exc``'s chain holds the TLS verification failure of a client that does
    not trust the run's test CA (``UNTRUSTED_ISSUER``)."""
    refused = caused_by(exc, ssl.SSLCertVerificationError)
    return isinstance(refused, ssl.SSLCertVerificationError) and (
        refused.verify_code == UNTRUSTED_ISSUER
    )


#: The forms of the test CA the second private-CA case passes as the trust parameter.
_TRUST_FORMS: dict[str, Callable[[Peer], ssl.SSLContext]] = {
    "a CA file": Peer.trust,
    "a capath directory": Peer.capath_trust,
}


def trust_tests(legs: list[Leg]) -> tuple[Callable[..., None], Callable[..., None]]:
    """The two private-CA cases of each leg, as two parametrized test functions for a
    peer test module to bind to its own ``test_`` names.

    Without the trust parameter the leg's TLS check refuses the test CA: the peer
    accepted the connection, so the dial reached it, and then no handshake completed and
    no request arrived; a leg reports the untrusted issuer, and a soft leg returns
    ``None``. With the parameter set to the test CA, the peer receives a request for the
    leg's path, at any point in the sequence, whatever the leg then returns: the peer
    answers 404. The second case runs with the test CA as a CA file and as the roots of a
    ``capath`` directory, which the context loads only at the handshake: a leg that read a
    context with no loaded certificate as certifi's bundle would refuse the peer there.
    The proxy variables name a listener of the
    harness's own (``_proxy()``) throughout, and neither case may connect to it: no leg the
    SDK builds takes a proxy from the environment. Before the first leg, the listener's
    canary shows that a client which does take one reaches it."""
    ids = [leg.name for leg in legs]

    @pytest.mark.parametrize("leg", legs, ids=ids)
    def refuses(leg: Leg, monkeypatch: pytest.MonkeyPatch) -> None:
        # httpx takes its roots from SSL_CERT_FILE when a transport leaves trust_env on.
        # The SDK reads no environment variable, so naming the test CA there changes nothing.
        monkeypatch.setenv("SSL_CERT_FILE", CA_FILE)
        proxy = _proxy()
        with serve() as peer:
            outcome = proxy.unused(lambda: drive(leg, peer, None))

            assert peer.accepted() >= 1, f"the dial never reached the peer: {outcome!r}"
            assert peer.handshakes() == 0
            assert peer.paths() == []
            if leg.soft:
                assert outcome == Outcome(), repr(outcome)
            else:
                assert certificate_refused(outcome.raised), repr(outcome.raised)

    @pytest.mark.parametrize("trust", _TRUST_FORMS.values(), ids=_TRUST_FORMS.keys())
    @pytest.mark.parametrize("leg", legs, ids=ids)
    def reaches(leg: Leg, trust: Callable[[Peer], ssl.SSLContext]) -> None:
        proxy = _proxy()
        with serve() as peer:
            outcome = proxy.unused(lambda: drive(leg, peer, trust(peer)))

            assert leg.path in peer.paths(), (peer.paths(), outcome)

    return refuses, reaches
