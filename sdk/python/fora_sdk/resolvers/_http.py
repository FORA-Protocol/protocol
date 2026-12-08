"""The one HTTP transport seam the fetching resolvers share.

The resolvers do their network I/O through ``httpx`` — an L2 runtime dependency.
The SDK's trust core (``fora_sdk.core`` / the signing primitives) IMPORTS no
third-party HTTP client and is IO-free; only these fetching faces take a
maintained one. (httpx/httpcore are still HARD package dependencies — the L1 and
L2 tiers ship as one distribution and the version ceilings that guard the
private-internals SSRF seam must bind every install — so "dependency-free"
scopes the CORE IMPORT surface, not the wheel; see pyproject.) httpx owns the
response state machine — status codes, redirects, 1xx,
decompression — so this module owns only the SSRF guard (a connection-level hook)
and the clients built on it; the reads and the fail-closed status→body taxonomy the
resolvers rely on are in :mod:`fora_sdk.resolvers._fetch`. There is no hand-rolled
``urllib`` handler chain to keep correct.

SSRF CONTRACT (mirrors the Go oracle): the WBA directory host is derived from a
caller-supplied Signature-Agent header and is fetched BEFORE the ed25519
signature check, so an unguarded default transport is a pre-auth SSRF lever
against internal networks. The WBA resolver therefore defaults to a client built
on the SSRF-GUARDED transport (:func:`ssrf_guard`): it resolves the host, rejects
any candidate that is a reserved / non-public address (see
:mod:`fora_sdk.resolvers._ssrf`), and connects PINNED to a checked IP — closing
the DNS-rebinding window (the peer that is validated is the peer that is dialed,
with no second lookup a rebinding DNS could steer). TLS ``server_hostname`` stays
the original name, so cert/SNI validation is unaffected. Every redirect hop goes back
through the same guarded transport: a hop out of https is refused with ``scheme_refused``,
and an https hop re-pins through the same guarded backend. The clients built here take the
redirect policy of :mod:`fora_sdk.resolvers._redirects`.
A client a caller passes as ``http`` is used as given, for its address check and its TLS
trust, which are the caller's responsibility (AGENTS.md, "SDK code"); every read still requires
https and caps the redirects (:mod:`fora_sdk.resolvers._fetch`). As in the Go oracle, every
request-derived host defaults to :func:`guarded_client`; only the well-known key resolver,
whose JWKS URL the operator fixes, defaults to :func:`configured_origin_client`, which dials
that URL's own host and port with no address guard and anything else through the guard.
"""

from __future__ import annotations

import asyncio
import socket
from typing import TYPE_CHECKING, Any

import httpcore
import httpx

# Not httpcore.AnyIOBackend: httpcore defines that name twice, as the real class and as a
# stub for a missing anyio, so a type checker cannot tell which one a subclass extends.
# anyio is an httpx dependency, so the real class is always there.
from httpcore._backends.anyio import AnyIOBackend

from fora_sdk._hostref import HTTPS_PORT
from fora_sdk._trust import tls_async_transport, tls_transport
from fora_sdk.resolvers import _fetch, _ssrf
from fora_sdk.resolvers._redirects import AsyncPolicyClient, PolicyClient

if TYPE_CHECKING:
    import ssl
    from collections.abc import Iterable

_TIMEOUT_S = 10.0

#: The ``httpx`` client arguments a guarded factory passes on: httpx's own client settings,
#: less the redirect cap and the environment policy the factory sets itself. Each shapes the
#: requests the client sends, and none decides how it connects. Any other argument is
#: refused, because the guarded transport is the only way the client dials: ``proxy`` (and
#: httpx 0.27's ``proxies``) and ``mounts`` would have httpx send some requests through a
#: transport it builds itself, around the address pin and the https-only check;
#: ``transport`` would replace the guarded one; and the settings of a transport httpx
#: builds itself (``cert``, ``limits``, ``http1``, ``http2``) would do nothing.
_REQUEST_ARGUMENTS = frozenset(
    {
        "auth",
        "params",
        "headers",
        "cookies",
        "timeout",
        "follow_redirects",
        "event_hooks",
        "base_url",
        "default_encoding",
    }
)


def _client_arguments(factory: str, httpx_kwargs: dict[str, Any]) -> dict[str, Any]:
    """The client arguments of a guarded client ``factory`` builds: the caller's
    ``httpx_kwargs`` over the factory's own settings. An argument that is not one of
    :data:`_REQUEST_ARGUMENTS` raises ``TypeError`` before anything is built."""
    refused = sorted(httpx_kwargs.keys() - _REQUEST_ARGUMENTS)
    if refused:
        raise TypeError(
            f"{factory}() takes no {', '.join(refused)}: a guarded client dials only through "
            "its guarded transport; pass your own client as http= for other transport settings"
        )
    return {
        "follow_redirects": True,
        "max_redirects": _ssrf.MAX_REDIRECTS,  # shared deny-by-default cap
        "timeout": _TIMEOUT_S,
        "trust_env": False,  # the environment policy of every SDK client
        **httpx_kwargs,
    }


class _AddressCheck:
    """The address check both guarded backends dial through.

    The classifier is bound once, when the backend is built, never looked up by name at
    dial time, so rebinding :func:`_ssrf.blocked_address` later does not reach a client
    already made. The classifier reads module state on each call, its prefix table, and a
    test could rebind that; the patch guard (``tests/test_guards_no_sdk_patching.py``) is
    what refuses such a test.

    Both backends resolve through it the same way. A resolution that raises one of
    :attr:`_UNRESOLVABLE` is a name the guard cannot resolve, and the backend answers it as
    a name with no address, so :meth:`_pinned` refuses it as it refuses an empty or a
    reserved answer.
    """

    #: What resolving a name the guard cannot resolve raises. ``OSError`` covers a failed
    #: lookup and the deadline the async backend puts on it (``TimeoutError``).
    #: ``UnicodeError`` is there because ``getaddrinfo`` IDNA-encodes the name before it
    #: resolves anything, and a label over 63 characters fails there with
    #: ``UnicodeEncodeError``. The domain reaches the guard off an UNVERIFIED offer or a
    #: delivery URL, and ``Offer.exchange`` puts no per-label limit on it.
    _UNRESOLVABLE = (OSError, UnicodeError)

    def __init__(self) -> None:
        super().__init__()
        self._blocked = _ssrf.blocked_address
        self._resolve_deadline_s = _fetch._TOTAL_FETCH_DEADLINE_S

    def _pinned(self, host: str, infos: list[Any]) -> str:
        """The checked address of ``host`` to dial, from its ``getaddrinfo`` answer
        ``infos``. An empty answer, or one with any reserved candidate, is refused: fail
        closed on a MIXED public/reserved answer too (any-reserved rule).

        The refusal is the same error for every reason (see :func:`_ssrf.refusal`), and it
        carries no cause: a resolver error chained to it would tell an unresolvable name
        from a reserved answer."""
        if not infos or any(self._blocked(info[4][0]) for info in infos):
            raise _ssrf.refusal(host) from None
        return str(infos[0][4][0])  # checked IP literal → no re-resolution at connect


class _GuardedBackend(_AddressCheck, httpcore.SyncBackend):
    """httpcore network backend that pins each dial to an SSRF-checked address.

    Resolving + checking + connecting happen against the SAME getaddrinfo result:
    every candidate is vetted (fail-closed on the whole name — a mixed
    public/reserved result is refused outright, so a rebinding/round-robin trick
    cannot land a later connect on the reserved member), then the connection is
    made to a checked IP LITERAL — httpcore does not re-resolve, so a rebinding
    DNS cannot steer the connect at a reserved address after the check. TLS
    ``start_tls`` still uses the original hostname, so cert/SNI validation is
    unaffected by the IP pinning. Runs on the initial URL and — because httpx
    re-dials every followed redirect through this same backend — on each redirect
    hop too.
    """

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        # Every refuse reason raises the SAME generic error (see _ssrf.refusal): it
        # neither echoes the resolved IP nor distinguishes an unresolvable host from
        # a resolved-reserved one, so it cannot be a pre-auth DNS oracle.
        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        except self._UNRESOLVABLE:
            infos = []  # a name the guard cannot resolve: refused as one with no address
        pinned = self._pinned(host, infos)
        return super().connect_tcp(pinned, port, timeout, local_address, socket_options)


def _install_guarded_backend(
    transport: httpx.HTTPTransport | httpx.AsyncHTTPTransport, backend: object
) -> None:
    """Swap ``transport``'s httpcore network backend for ``backend``, FAILING CLOSED
    if the private seam this depends on has moved.

    The guard attaches via ``transport._pool._network_backend`` — httpx/httpcore
    PRIVATE internals with no stability contract. A future release that renamed
    them would make a bare assignment a silent no-op (Python creates a dead
    attribute, no error) and leave the fetch path UNGUARDED — a pre-auth SSRF
    regression that ships green. So: verify the attribute EXISTS before assigning
    (a rename of ``_pool`` or ``_network_backend`` raises here, loudly, rather than
    dialing unguarded), then verify the swap actually took the object AFTER. The
    upper version pin (pyproject) keeps us on verified internals; this is the
    runtime backstop if the pin is ever loosened past a breaking release.
    """
    pool = getattr(transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        raise RuntimeError(
            "SSRF guard cannot attach: httpx transport no longer exposes "
            "_pool._network_backend (httpx/httpcore internals changed). Refusing to "
            "return an UNGUARDED client — verify the internals and pin httpx<0.29, httpcore<2."
        )
    pool._network_backend = backend
    if pool._network_backend is not backend:
        raise RuntimeError(
            "SSRF guard install did not take effect: transport._pool._network_backend "
            "did not accept the guarded backend (httpx/httpcore internals changed)."
        )


def ssrf_guard(*, verify: ssl.SSLContext | None = None) -> httpx.HTTPTransport:
    """An SSRF-guarded httpx transport, injectable into any ``httpx.Client``.

    DX::

        httpx.Client(transport=ssrf_guard(), follow_redirects=True)

    The guard runs at the connection (dial) seam — where the DNS-rebinding window
    is actually closed — so httpx keeps owning status/redirects/1xx. A blocked
    target raises :class:`~fora_sdk.resolvers._ssrf.SsrfError` (an ``OSError``).
    ``verify`` replaces the TLS roots, which are certifi's by default. It must be an
    ``ssl.SSLContext`` that checks the certificate and the hostname, or it is refused, and
    it should be made for the SDK: httpcore sets the ALPN protocols on it at each
    connection, overwriting those another client set.
    """
    transport = tls_transport(verify)
    # httpx.HTTPTransport builds an httpcore ConnectionPool with all the right ssl
    # context/limits; we only swap its network backend so every connection dials
    # through the SSRF check. Set before first use so all connections pick it up.
    # Fail-closed if the private seam moved — never return an unguarded transport.
    _install_guarded_backend(transport, _GuardedBackend())
    return transport


class _SchemeCheck:
    """The scheme check both scheme-guard transports run before the wrapped transport.

    The scheme decision, :func:`_ssrf.https_allowed`, is bound once, when the transport is
    built, never looked up by name per request, so rebinding it later does not reach a
    client already made. It reads no module state.
    """

    def __init__(self, inner: httpx.BaseTransport | httpx.AsyncBaseTransport) -> None:
        super().__init__()
        self._inner = inner
        self._https_allowed = _ssrf.https_allowed

    def _require_https(self, scheme: str) -> None:
        """Raise :class:`_ssrf.SchemeRefusedError` for a scheme the bound decision refuses."""
        if not self._https_allowed(scheme):
            raise _ssrf.SchemeRefusedError(scheme)


class _SchemeGuardTransport(_SchemeCheck, httpx.BaseTransport):
    """Wraps a sync transport to gate the request scheme (initial AND each redirect
    hop, since httpx re-dispatches redirects through the same transport) before the
    wrapped transport's dial."""

    _inner: httpx.BaseTransport

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self._require_https(request.url.scheme)
        return self._inner.handle_request(request)

    def close(self) -> None:
        self._inner.close()


def guarded_client(*, verify: ssl.SSLContext | None = None, **httpx_kwargs: Any) -> httpx.Client:
    """The ONE public sync guarded-client factory — every consumer's sync client
    for any third-party-influenceable fetch. It has no switch: the dial-time address
    guard is always on and https is the only scheme, and nothing it reads or takes, the
    environment included, relaxes either. A client a caller passes to a fetch instead is
    used as given and is the caller's responsibility (AGENTS.md, "SDK code"), and a document
    read still holds its own rules over it, https on every hop and the redirect cap among
    them (:func:`~fora_sdk.resolvers._fetch.fetch_document`). httpx consults no
    HTTP(S)_PROXY for a client given its own transport, and the client and its transport
    both take ``trust_env=False``, so a set proxy cannot tunnel a private target past the
    dial guard. ``verify`` is as for :func:`ssrf_guard`. The keyword arguments that shape a
    request (``auth``, ``params``, ``headers``, ``cookies``, ``timeout``,
    ``follow_redirects``, ``event_hooks``, ``base_url``, ``default_encoding``) pass to
    ``httpx.Client``; any other raises ``TypeError`` before anything is built, so no
    argument routes a request around the guarded transport (``proxy``, ``mounts``) or
    changes the redirect cap or the environment policy the factory sets."""
    kwargs = _client_arguments("guarded_client", httpx_kwargs)
    return PolicyClient(transport=_SchemeGuardTransport(ssrf_guard(verify=verify)), **kwargs)


class _AsyncGuardedBackend(_AddressCheck, AnyIOBackend):
    """Async twin of :class:`_GuardedBackend` — pins each dial to an SSRF-checked
    address on the asyncio event loop.

    Resolves the host via the loop's non-blocking ``getaddrinfo`` (so a slow or
    hostile DNS answer cannot stall the loop), fail-closed vets EVERY resolved
    candidate against the classifier bound when the backend was built (see
    :class:`_AddressCheck`; a mixed public/reserved result is refused outright), then
    connects to a CHECKED IP LITERAL — httpcore does not re-resolve, so a rebinding
    DNS cannot steer the connect at a reserved address after the check. TLS
    ``start_tls`` still uses the original hostname, so cert/SNI validation is
    unaffected. Runs on the initial URL and on every followed redirect hop (httpx
    re-dials each through this same backend). This is the connect-time closure of the
    DNS-rebinding window the async path previously
    lacked, bringing it to parity with the Go dialer's dial-time check.
    """

    # What follows the port is httpcore's AsyncNetworkBackend.connect_tcp contract (the
    # timeout, the local address and the socket options), passed to it as it arrives.
    async def connect_tcp(
        self,
        host: str,
        port: int,
        *args: Any,
        **kwargs: Any,
    ) -> httpcore.AsyncNetworkStream:
        loop = asyncio.get_running_loop()
        # Bound the resolution: httpx's per-phase timeout does not cover our
        # getaddrinfo, so cap it explicitly (an overall wall-clock budget) — a slow
        # or hostile DNS answer cannot stall the loop past the deadline. Every refuse
        # reason raises the SAME generic error (no resolved IP, no NXDOMAIN-vs-private
        # distinction) so it cannot be a pre-auth DNS oracle.
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, port, proto=socket.IPPROTO_TCP),
                timeout=self._resolve_deadline_s,
            )
        except self._UNRESOLVABLE:
            infos = []  # a name the guard cannot resolve: refused as one with no address
        pinned = self._pinned(host, infos)
        return await super().connect_tcp(pinned, port, *args, **kwargs)


def async_ssrf_guard(*, verify: ssl.SSLContext | None = None) -> httpx.AsyncHTTPTransport:
    """An SSRF-guarded async httpx transport, injectable into any ``httpx.AsyncClient``.

    The async twin of :func:`ssrf_guard`: the guard runs at the connection (dial)
    seam — where the DNS-rebinding window is actually closed — so httpx keeps
    owning status/redirects/1xx. A blocked target raises
    :class:`~fora_sdk.resolvers._ssrf.SsrfError` (an ``OSError``). ``verify`` is as
    for :func:`ssrf_guard`.
    """
    transport = tls_async_transport(verify)
    # Fail-closed if the private seam moved — never return an unguarded transport.
    _install_guarded_backend(transport, _AsyncGuardedBackend())
    return transport


class _AsyncSchemeGuardTransport(_SchemeCheck, httpx.AsyncBaseTransport):
    """Async twin of :class:`_SchemeGuardTransport`: gates the request scheme on the
    initial dial and every redirect hop before the wrapped async transport dials."""

    _inner: httpx.AsyncBaseTransport

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self._require_https(request.url.scheme)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def guarded_async_client(
    *, verify: ssl.SSLContext | None = None, **httpx_kwargs: Any
) -> httpx.AsyncClient:
    """The ONE public async guarded-client factory — the async twin of
    :func:`guarded_client` for third-party-influenceable fetches (a broker-relayed
    exchange domain, a signed-URL content origin). The same policy, with no switch:
    the address guard is always on and https is the only scheme, and, as there, no
    HTTP(S)_PROXY is consulted; ``verify`` and the keyword arguments it takes are as for
    :func:`guarded_client`, which pass to ``httpx.AsyncClient``."""
    kwargs = _client_arguments("guarded_async_client", httpx_kwargs)
    return AsyncPolicyClient(
        transport=_AsyncSchemeGuardTransport(async_ssrf_guard(verify=verify)), **kwargs
    )


def _authority(url: httpx.URL) -> str:
    """The host and port a dial of ``url`` reads: lower case, with https's port written out."""
    return f"{url.host.lower()}:{url.port or HTTPS_PORT}"


class _OriginTransport(httpx.BaseTransport):
    """Sends a request to the configured origin over the plain transport and every other
    request over the guarded one: the operator chose the origin's address, and a redirect
    to another host or port is the server's choice."""

    def __init__(
        self, origin: str, plain: httpx.BaseTransport, guarded: httpx.BaseTransport
    ) -> None:
        self._origin = origin
        self._plain = plain
        self._guarded = guarded

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        inner = self._plain if _authority(request.url) == self._origin else self._guarded
        return inner.handle_request(request)

    def close(self) -> None:
        self._plain.close()
        self._guarded.close()


def configured_origin_client(url: str, *, verify: ssl.SSLContext | None = None) -> httpx.Client:
    """The default for a resolver whose URL is FIXED and operator-chosen: a client that
    dials ``url``'s host and port with no address guard, over https alone, and dials a
    redirect to any other host or port through the SSRF guard. A URL that does not parse
    names no origin, so every dial is guarded. ``verify`` is as for :func:`ssrf_guard`.

    Which default a resolver takes follows its URL's PROVENANCE, and that is the whole
    rule: the Go oracle states it in the options struct these ports mirror. A fixed
    operator-chosen address (the well-known JWKS) takes this client; an on-prem JWKS may
    legitimately be private, and the operator rather than an attacker chose it. A
    REQUEST-DERIVED host, the WBA directory named by a Signature-Agent header or an
    Exchange domain read off an offer or a registration, takes ``guarded_client``, because
    the party choosing the address is not the party running the process. The operator's
    choice covers the configured address and nothing the server answers with.

    Do not reach for this client for a new resolver without first asking where its URL
    comes from.
    """
    try:
        origin = _authority(httpx.URL(url))
    except httpx.InvalidURL:
        origin = ""
    transport = _OriginTransport(origin, tls_transport(verify), ssrf_guard(verify=verify))
    return PolicyClient(
        transport=_SchemeGuardTransport(transport),
        follow_redirects=True,
        max_redirects=_ssrf.MAX_REDIRECTS,
        timeout=_TIMEOUT_S,
        trust_env=False,
    )
