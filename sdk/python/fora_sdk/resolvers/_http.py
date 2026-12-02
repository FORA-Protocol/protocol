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
a redirect answer whose ``Location`` does not parse or carries credentials with
``malformed_url`` or ``redirect_refused`` (:func:`_refused_redirect`), the hop past the cap
with ``redirect_refused``, and an https hop re-pins through the same guarded backend.
A client a caller passes as ``http`` is used as given and is the
caller's responsibility (AGENTS.md, "SDK code"). As in the Go oracle, every request-derived host
defaults to :func:`guarded_client`; only the well-known key resolver, whose JWKS URL the
operator fixes, defaults to the plain :func:`default_client`.
"""

from __future__ import annotations

import asyncio
import socket
from typing import TYPE_CHECKING, Any

import httpcore
import httpx

from fora_sdk.resolvers import _fetch, _ssrf
from fora_sdk.resolvers._trust import plain_client, tls_async_transport, tls_transport

if TYPE_CHECKING:
    import ssl
    from collections.abc import Iterable

_TIMEOUT_S = 10.0


class _AddressCheck:
    """The address check both guarded backends dial through.

    The classifier is bound once, when the backend is built, never looked up by name at
    dial time: a client that was built guarded stays guarded whatever later rebinds
    :func:`_ssrf.blocked_address` in its module.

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

    The check is bound once, when the transport is built, never looked up by name per
    request: a client that was built guarded stays guarded whatever later rebinds
    :func:`_ssrf.require_https` in its module, as :class:`_AddressCheck` binds the
    classifier.
    """

    def __init__(self, inner: httpx.BaseTransport | httpx.AsyncBaseTransport) -> None:
        super().__init__()
        self._inner = inner
        self._require_https = _ssrf.require_https


def _refused_redirect(request: httpx.Request, response: httpx.Response) -> Exception | None:
    """The refusal of a redirect answer httpx would build its next hop from, or None.

    A ``Location`` httpx cannot parse raises httpx's own ``RemoteProtocolError``, caused
    by the ``malformed_url`` refusal; one that carries credentials raises an
    :class:`~fora_sdk.resolvers._ssrf.SsrfError` caused by the ``redirect_refused``
    refusal. httpx parses a redirect answer's ``Location`` whether or not it follows it,
    and so does this check, before httpx sees the answer. Ports of the Go guarded client's
    Location check and its credentials check.
    """
    if not response.has_redirect_location:
        return None
    refusal: Exception
    try:
        target = request.url.join(response.headers["Location"])
    except httpx.InvalidURL as exc:
        refusal = httpx.RemoteProtocolError(f"invalid URL in a redirect's Location: {exc}")
        refusal.__cause__ = _ssrf.malformed_url(exc)
        return refusal
    if not target.userinfo:
        return None
    refusal = _ssrf.SsrfError("refusing a redirect carrying credentials")
    refusal.__cause__ = _ssrf.redirect_refusal("a redirect carrying credentials")
    return refusal


class _SchemeGuardTransport(_SchemeCheck, httpx.BaseTransport):
    """Wraps a sync transport to gate the request scheme (initial AND each redirect
    hop, since httpx re-dispatches redirects through the same transport) before the
    wrapped transport's dial, and to refuse a redirect answer :func:`_refused_redirect`
    refuses before httpx follows it."""

    _inner: httpx.BaseTransport

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self._require_https(request.url.scheme)
        response = self._inner.handle_request(request)
        refusal = _refused_redirect(request, response)
        if refusal is not None:
            response.close()
            raise refusal
        return response

    def close(self) -> None:
        self._inner.close()


class _GuardedClient(httpx.Client):
    """The client :func:`guarded_client` builds: an ``httpx.Client`` whose refusal of the
    redirect past its cap, httpx's ``TooManyRedirects``, is caused by the
    ``redirect_refused`` refusal, so it carries the token the Go and TypeScript guarded
    clients report."""

    def send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
        try:
            return super().send(request, **kwargs)
        except httpx.TooManyRedirects as exc:
            raise exc from _ssrf.redirect_refusal(f"more than {self.max_redirects} redirects")


class _GuardedAsyncClient(httpx.AsyncClient):
    """The client :func:`guarded_async_client` builds: the async twin of
    :class:`_GuardedClient`."""

    async def send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
        try:
            return await super().send(request, **kwargs)
        except httpx.TooManyRedirects as exc:
            raise exc from _ssrf.redirect_refusal(f"more than {self.max_redirects} redirects")


def guarded_client(*, verify: ssl.SSLContext | None = None, **httpx_kwargs: Any) -> httpx.Client:
    """The ONE public sync guarded-client factory — every consumer's sync client
    for any third-party-influenceable fetch. It has no switch: the dial-time address
    guard is always on and https is the only scheme, and nothing it reads, the
    environment included, relaxes either. A client a caller passes to a fetch instead is
    used as given and is the caller's responsibility (AGENTS.md, "SDK code"). httpx consults no
    HTTP(S)_PROXY for a client given its own transport, and the client and its transport
    both take ``trust_env=False``, so a set proxy cannot tunnel a private target past the
    dial guard. ``verify`` is as for :func:`ssrf_guard`. Extra kwargs pass to
    ``httpx.Client``."""
    httpx_kwargs.setdefault("follow_redirects", True)
    httpx_kwargs.setdefault("max_redirects", _ssrf.MAX_REDIRECTS)  # shared deny-by-default cap
    httpx_kwargs.setdefault("timeout", _TIMEOUT_S)
    httpx_kwargs.setdefault("trust_env", False)  # the environment policy of every SDK client
    return _GuardedClient(
        transport=_SchemeGuardTransport(ssrf_guard(verify=verify)), **httpx_kwargs
    )


class _AsyncGuardedBackend(_AddressCheck, httpcore.AnyIOBackend):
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

    # timeout is httpcore's AsyncNetworkBackend.connect_tcp override contract, not
    # a knob of ours to redesign as asyncio.timeout — hence the ASYNC109 waiver.
    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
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
                timeout=_fetch._TOTAL_FETCH_DEADLINE_S,
            )
        except self._UNRESOLVABLE:
            infos = []  # a name the guard cannot resolve: refused as one with no address
        pinned = self._pinned(host, infos)
        return await super().connect_tcp(pinned, port, timeout, local_address, socket_options)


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
    initial dial and every redirect hop before the wrapped async transport dials, and
    refuses the same redirect answers."""

    _inner: httpx.AsyncBaseTransport

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self._require_https(request.url.scheme)
        response = await self._inner.handle_async_request(request)
        refusal = _refused_redirect(request, response)
        if refusal is not None:
            await response.aclose()
            raise refusal
        return response

    async def aclose(self) -> None:
        await self._inner.aclose()


def guarded_async_client(
    *, verify: ssl.SSLContext | None = None, **httpx_kwargs: Any
) -> httpx.AsyncClient:
    """The ONE public async guarded-client factory — the async twin of
    :func:`guarded_client` for third-party-influenceable fetches (a broker-relayed
    exchange domain, a signed-URL content origin). The same policy, with no switch:
    the address guard is always on and https is the only scheme, and, as there, no
    HTTP(S)_PROXY is consulted; ``verify`` is as for :func:`guarded_client`. Extra
    keyword arguments pass through to ``httpx.AsyncClient``."""
    httpx_kwargs.setdefault("follow_redirects", True)
    httpx_kwargs.setdefault("max_redirects", _ssrf.MAX_REDIRECTS)  # shared deny-by-default cap
    httpx_kwargs.setdefault("timeout", _TIMEOUT_S)
    httpx_kwargs.setdefault("trust_env", False)  # the environment policy of every SDK client
    return _GuardedAsyncClient(
        transport=_AsyncSchemeGuardTransport(async_ssrf_guard(verify=verify)), **httpx_kwargs
    )


def default_client(*, verify: ssl.SSLContext | None = None) -> httpx.Client:
    """The default for a resolver whose URL is FIXED and operator-chosen: a plain
    (UNGUARDED) client. ``verify`` is as for :func:`ssrf_guard`.

    Which default a resolver takes follows its URL's PROVENANCE, and that is the whole
    rule — the Go oracle states it in the options struct these ports mirror. A fixed
    operator-chosen address (the well-known JWKS) takes this client; an on-prem JWKS
    may legitimately be private, and the operator rather than an attacker chose it. A
    REQUEST-DERIVED host — the WBA directory named by a Signature-Agent header, an
    Exchange domain read off an offer or a registration — takes ``guarded_client``,
    because the party choosing the address is not the party running the process.

    Do not reach for this client for a new resolver without first asking where its URL
    comes from.
    """
    return plain_client(
        verify, follow_redirects=True, max_redirects=_ssrf.MAX_REDIRECTS, timeout=_TIMEOUT_S
    )
