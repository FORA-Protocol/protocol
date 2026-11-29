"""The one HTTP transport seam the fetching resolvers share.

The resolvers do their network I/O through ``httpx`` — an L2 runtime dependency.
The SDK's trust core (``fora_sdk.core`` / the signing primitives) IMPORTS no
third-party HTTP client and is IO-free; only these fetching faces take a
maintained one. (httpx/httpcore are still HARD package dependencies — the L1 and
L2 tiers ship as one distribution and the version ceilings that guard the
private-internals SSRF seam must bind every install — so "dependency-free"
scopes the CORE IMPORT surface, not the wheel; see pyproject.) httpx owns the
response state machine — status codes, redirects, 1xx,
decompression — so this module owns only two things: the SSRF guard (a
connection-level hook) and the fail-closed status→body taxonomy the resolvers
rely on. There is no hand-rolled ``urllib`` handler chain to keep correct.

SSRF CONTRACT (mirrors the Go oracle): the WBA directory host is derived from a
caller-supplied Signature-Agent header and is fetched BEFORE the ed25519
signature check, so an unguarded default transport is a pre-auth SSRF lever
against internal networks. The WBA resolver therefore defaults to a client built
on the SSRF-GUARDED transport (:func:`ssrf_guard`): it resolves the host, rejects
any candidate that is a reserved / non-public address (see
:mod:`fora_sdk.resolvers._ssrf`), and connects PINNED to a checked IP — closing
the DNS-rebinding window (the peer that is validated is the peer that is dialed,
with no second lookup a rebinding DNS could steer). TLS ``server_hostname`` stays
the original name, so cert/SNI validation is unaffected. A redirect into a non-http(s) scheme
has no httpx transport and is refused (``httpx.UnsupportedProtocol``); an http(s) redirect
re-pins through the same guarded backend. As in the Go oracle, every request-derived host
defaults to :func:`guarded_client`; only the well-known key resolver, whose JWKS URL the
operator fixes, defaults to the plain :func:`default_client`.
"""

from __future__ import annotations

import asyncio
import os
import socket
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import httpcore
import httpx

from fora_sdk.resolvers import _ssrf
from fora_sdk.resolvers._trust import plain_client, tls_async_transport, tls_transport
from fora_sdk.resolvers.errors import (
    DirectoryUnavailableError,
    DocumentNotFoundError,
    RedirectRefusedError,
)

if TYPE_CHECKING:
    import ssl
    from collections.abc import Iterable

_MAX_DOC_BYTES = 1 << 20  # 1 MiB — well-known documents are small
_TIMEOUT_S = 10.0
_HTTP_OK = 200
_HTTP_NOT_FOUND = 404
_HTTP_REDIRECTS = range(300, 400)

# Overall wall-clock budget for ONE guarded GET. httpx's timeout is PER-PHASE
# (connect / read / write / pool) and does NOT cover the getaddrinfo the guarded
# backend runs before handing off to httpcore, so a slow or hostile DNS answer
# could otherwise pin a Resolve call or the revocation poller with no total bound.
# This caps the whole operation: the blocking work runs in a daemon thread the
# caller abandons on timeout (see _call_with_deadline), so a stuck getaddrinfo
# leaks a harmless daemon thread rather than blocking forever. Module-level so a
# test can shrink it. Generous vs _TIMEOUT_S so a genuinely slow-but-alive fetch is
# not cut, yet the previously-unbounded resolution now has a ceiling.
_TOTAL_FETCH_DEADLINE_S = 30.0

# The two orthogonal env flags the ONE guarded-client factory reads. Both default
# off (the guarded posture); an operator opts out of a guard by setting its flag.
# Identical to the Go/TS SDK factories — no deployment-stack allow-list, no config error.
_ENV_SKIP_SSRF = "SKIP_SSRF"  # truthy → drop the dial-time address guard
_ENV_ALLOW_INSECURE = "ALLOW_INSECURE"  # truthy → permit plaintext http (else https-only)


def _env_flag(name: str) -> bool:
    """Read a boolean env flag: True iff the value is ``"true"`` (any case) or
    ``"1"``. Every other value (including unset and ``"0"``) is False."""
    return os.environ.get(name, "").lower() in {"true", "1"}


def _skip_ssrf() -> bool:
    """Whether the dial-time address guard is disabled (SKIP_SSRF)."""
    return _env_flag(_ENV_SKIP_SSRF)


def _allow_insecure() -> bool:
    """Whether plaintext http is permitted (ALLOW_INSECURE); else https-only."""
    return _env_flag(_ENV_ALLOW_INSECURE)


class _GuardedBackend(httpcore.SyncBackend):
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
        except (OSError, UnicodeError) as exc:
            # UnicodeError, not only OSError: getaddrinfo IDNA-encodes the name first,
            # and a label over 63 characters fails there with UnicodeEncodeError. That
            # is not a resolution answer, so it must refuse like any other name the
            # guard cannot resolve rather than escape as a raw codec error. The domain
            # reaches here off an UNVERIFIED offer, and Offer.exchange puts no
            # per-label limit on it.
            raise _ssrf.refusal(host) from exc
        if not infos or any(_ssrf.blocked_address(info[4][0]) for info in infos):
            # Fail closed on a MIXED public/reserved answer too (any-reserved rule).
            raise _ssrf.refusal(host)
        pinned = infos[0][4][0]  # checked IP literal → no re-resolution at connect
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
    ``verify`` replaces the TLS roots, which are certifi's by default.
    """
    transport = tls_transport(verify)
    # Swap only the network backend, before first use; fail closed if the seam moved.
    _install_guarded_backend(transport, _GuardedBackend())
    return transport


def _require_scheme(scheme: str, *, allow_http: bool) -> None:
    """Enforce the uniform scheme policy before a dial: https always, plaintext
    http ONLY under the granted relax. A denied scheme raises the dial-time
    :class:`_ssrf.SsrfError` (never reaching the transport)."""
    lowered = scheme.lower()
    if lowered == "https" or (allow_http and lowered == "http"):
        return
    raise _ssrf.SsrfError(f"refusing to dial non-https scheme {scheme!r} (SSRF guard)")


class _SchemeGuardTransport(httpx.BaseTransport):
    """Wraps a sync transport to gate the request scheme (initial AND each redirect
    hop, since httpx re-dispatches redirects through the same transport) before the
    wrapped transport's dial."""

    def __init__(self, inner: httpx.BaseTransport, *, allow_http: bool) -> None:
        self._inner = inner
        self._allow_http = allow_http

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        _require_scheme(request.url.scheme, allow_http=self._allow_http)
        return self._inner.handle_request(request)

    def close(self) -> None:
        self._inner.close()


def guarded_client(*, verify: ssl.SSLContext | None = None, **httpx_kwargs: Any) -> httpx.Client:
    """The ONE public sync guarded-client factory — every consumer's sync client
    for any third-party-influenceable fetch. Two orthogonal env flags drive it:
    SKIP_SSRF toggles the dial-time address guard (default: on), ALLOW_INSECURE
    toggles the scheme guard (default: https-only). The guarded path dials through
    a no-proxy transport (``trust_env=False``), so a set HTTP(S)_PROXY cannot
    tunnel a private target past the dial guard. ``verify`` is as for
    :func:`ssrf_guard`. Extra kwargs pass to ``httpx.Client``."""
    httpx_kwargs.setdefault("follow_redirects", True)
    httpx_kwargs.setdefault("max_redirects", _ssrf.MAX_REDIRECTS)  # shared deny-by-default cap
    httpx_kwargs.setdefault("timeout", _TIMEOUT_S)
    httpx_kwargs.setdefault("trust_env", False)  # no env proxy tunnels past the dial guard
    inner = tls_transport(verify) if _skip_ssrf() else ssrf_guard(verify=verify)
    return httpx.Client(
        transport=_SchemeGuardTransport(inner, allow_http=_allow_insecure()), **httpx_kwargs
    )


class _AsyncGuardedBackend(httpcore.AnyIOBackend):
    """Async twin of :class:`_GuardedBackend` — pins each dial to an SSRF-checked
    address on the asyncio event loop.

    Resolves the host via the loop's non-blocking ``getaddrinfo`` (so a slow or
    hostile DNS answer cannot stall the loop), fail-closed vets EVERY resolved
    candidate against :func:`_ssrf.blocked_address` (a mixed public/reserved
    result is refused outright), then connects to a CHECKED IP LITERAL — httpcore
    does not re-resolve, so a rebinding DNS cannot steer the connect at a reserved
    address after the check. TLS ``start_tls`` still uses the original hostname,
    so cert/SNI validation is unaffected. Runs on the initial URL and on every
    followed redirect hop (httpx re-dials each through this same backend). This is
    the connect-time closure of the DNS-rebinding window the async path previously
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
                timeout=_TOTAL_FETCH_DEADLINE_S,
            )
        except OSError as exc:  # OSError covers TimeoutError (asyncio.wait_for) too
            raise _ssrf.refusal(host) from exc
        if not infos or any(_ssrf.blocked_address(info[4][0]) for info in infos):
            # Fail closed on a MIXED public/reserved answer too (any-reserved rule).
            raise _ssrf.refusal(host)
        pinned = infos[0][4][0]  # checked IP literal → no re-resolution at connect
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


class _AsyncSchemeGuardTransport(httpx.AsyncBaseTransport):
    """Async twin of :class:`_SchemeGuardTransport`: gates the request scheme on the
    initial dial and every redirect hop before the wrapped async transport dials."""

    def __init__(self, inner: httpx.AsyncBaseTransport, *, allow_http: bool) -> None:
        self._inner = inner
        self._allow_http = allow_http

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        _require_scheme(request.url.scheme, allow_http=self._allow_http)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def guarded_async_client(
    *, verify: ssl.SSLContext | None = None, **httpx_kwargs: Any
) -> httpx.AsyncClient:
    """The ONE public async guarded-client factory — the async twin of
    :func:`guarded_client` for third-party-influenceable fetches (a broker-relayed
    exchange domain, a signed-URL content origin). The same two orthogonal env
    flags drive it: SKIP_SSRF toggles the dial-time address guard (default: on),
    ALLOW_INSECURE toggles the scheme guard (default: https-only). The guarded path
    dials through a no-proxy transport (``trust_env=False``); ``verify`` is as for
    :func:`guarded_client`. Extra keyword arguments pass through to ``httpx.AsyncClient``."""
    httpx_kwargs.setdefault("follow_redirects", True)
    httpx_kwargs.setdefault("max_redirects", _ssrf.MAX_REDIRECTS)  # shared deny-by-default cap
    httpx_kwargs.setdefault("timeout", _TIMEOUT_S)
    httpx_kwargs.setdefault("trust_env", False)  # no env proxy tunnels past the dial guard
    inner = tls_async_transport(verify) if _skip_ssrf() else async_ssrf_guard(verify=verify)
    return httpx.AsyncClient(
        transport=_AsyncSchemeGuardTransport(inner, allow_http=_allow_insecure()), **httpx_kwargs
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


def _call_with_deadline(fn: Any, deadline_s: float, url: str) -> _Answer:
    """Run ``fn`` under an OVERALL wall-clock budget and return its result.

    The blocking work (getaddrinfo + the httpx stream) runs in a DAEMON thread; if
    it has not finished within ``deadline_s`` the caller returns with a
    ``TimeoutError`` (an ``OSError``, so it flows through fetch_document/fetch_soft's
    transport-failure arms) and the stuck thread is abandoned — a hostile DNS /
    origin cannot pin the caller past the budget. A daemon thread never blocks
    interpreter exit, so an abandoned getaddrinfo leaks harmlessly.
    """
    box: dict[str, Any] = {}
    done = threading.Event()

    def _worker() -> None:
        try:
            box["value"] = fn()
        except Exception as exc:  # captured and re-raised on the caller thread
            box["error"] = exc
        finally:
            done.set()

    threading.Thread(target=_worker, daemon=True).start()
    if not done.wait(deadline_s):
        raise TimeoutError(f"guarded fetch exceeded {deadline_s}s budget for {url}")
    if "error" in box:
        raise box["error"]
    result: _Answer = box["value"]
    return result


@dataclass(frozen=True)
class _Answer:
    status: int
    body: bytes
    content_type: str | None
    headers: dict[str, str] = field(default_factory=dict)


class _TooLargeError(OSError):
    """A document past ``_MAX_DOC_BYTES``. An ``OSError`` so it leaves through the same
    transport-failure arm as every other way a fetch can fail: a document the reader
    did not read whole is a document it did not read."""


def _stream_bounded(client: httpx.Client, url: str, *, follow_redirects: bool = True) -> _Answer:
    """GET ``url``; the body bounded to ``_MAX_DOC_BYTES``.

    Streams so a hostile origin cannot force an unbounded read, and REFUSES a body past
    the cap rather than truncating it: a truncated document that happens to decode is
    worse than a refusal, and a truncated license document would be reported as a
    digest mismatch it is not. A non-2xx returns an empty body for the caller to
    classify. httpx owns redirect following and status handling — a non-2xx is an
    ordinary response, never a crash. With ``follow_redirects`` off, a 3xx is returned
    as itself, which :func:`fetch_document` refuses as a :class:`RedirectRefusedError`.
    """
    with client.stream("GET", url, follow_redirects=follow_redirects) as resp:
        content_type = resp.headers.get("content-type")
        if resp.status_code != _HTTP_OK:
            return _Answer(resp.status_code, b"", content_type)
        chunks: list[bytes] = []
        total = 0
        for chunk in resp.iter_bytes():
            total += len(chunk)
            if total > _MAX_DOC_BYTES:
                raise _TooLargeError(f"document exceeds the {_MAX_DOC_BYTES} byte cap")
            chunks.append(chunk)
        # httpx joins a repeated field's lines with ", ", the RFC 9421 reading of a header.
        headers = dict(resp.headers.items())
        return _Answer(_HTTP_OK, b"".join(chunks), content_type, headers)


def _get_bounded(client: httpx.Client, url: str, *, follow_redirects: bool = True) -> _Answer:
    """GET ``url`` under the overall wall-clock budget.

    Wraps :func:`_stream_bounded` in :func:`_call_with_deadline` so the whole GET —
    including the getaddrinfo the guarded backend runs, which httpx's per-phase
    timeout does not cover — is bounded by ``_TOTAL_FETCH_DEADLINE_S``.
    """
    return _call_with_deadline(
        lambda: _stream_bounded(client, url, follow_redirects=follow_redirects),
        _TOTAL_FETCH_DEADLINE_S,
        url,
    )


@dataclass(frozen=True)
class Fetched:
    """One document as it was served: its bytes and the media type it was labelled with."""

    url: str
    body: bytes
    #: The ``Content-Type`` essence (type/subtype), lowercased, parameters stripped.
    #: ``None`` when the response carried none.
    media_type: str | None
    #: The response headers, lowercase-keyed, a repeated field's lines joined with
    #: ", ". A key directory's response signatures are read from them.
    headers: dict[str, str] = field(default_factory=dict)


def media_type_essence(header: str | None) -> str | None:
    """The type/subtype of a ``Content-Type`` value, lowercased, parameters dropped."""
    if header is None:
        return None
    essence = header.split(";", 1)[0].strip().lower()
    return essence or None


def fetch_document(client: httpx.Client, url: str, *, follow_redirects: bool = True) -> Fetched:
    """GET ``url``; return the body and its media type on 200, else raise
    DirectoryUnavailableError. A 404 raises its subclass DocumentNotFoundError.

    A transport failure (an ``httpx.HTTPError`` — including a redirect to an
    unsupported scheme — or an ``OSError``, which ``SsrfError`` and the over-cap refusal
    are) or a non-200 status is a fail-closed halt: the taxonomy a composite relies on to
    distinguish an outage from an unknown key. A blocked SSRF target surfaces here
    as an outage, never a valid empty doc.

    ``httpx.InvalidURL`` and ``ValueError`` are folded in HERE, at the one place every
    caller passes through, rather than by each caller. ``url`` is built from a domain
    that arrives off an UNVERIFIED offer, and two wire-valid domains make httpx raise
    something that is neither an ``HTTPError`` nor an ``OSError``: a malformed ``xn--``
    A-label makes ``URL.host`` raise ``idna.IDNAError`` while building the request, and
    an over-long label raises ``UnicodeEncodeError``. Both are ``ValueError``
    subclasses. Leaving them to escape made a single bad exchange raise out of a caller
    that had promised to contain it.

    ``follow_redirects=False`` refuses every redirect, whatever policy the client
    carries: a key directory answers 200 itself, because its address is the origin its
    signer committed to and a redirect would hand key lookup to another one. Any 3xx then
    raises the subclass RedirectRefusedError, naming the read and its status and never
    the Location. A Location httpx cannot parse fails inside the client before the
    status is seen, and is a plain DirectoryUnavailableError.
    """
    try:
        answer = _get_bounded(client, url, follow_redirects=follow_redirects)
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as exc:
        raise DirectoryUnavailableError(f"fetch {url}") from exc
    if answer.status != _HTTP_OK:
        if not follow_redirects and answer.status in _HTTP_REDIRECTS:
            raise RedirectRefusedError(
                f"status {answer.status} for {url}: "
                "a key directory is never fetched through a redirect"
            )
        if answer.status == _HTTP_NOT_FOUND:
            raise DocumentNotFoundError(f"status {answer.status} for {url}")
        raise DirectoryUnavailableError(f"status {answer.status} for {url}")
    return Fetched(
        url=url,
        body=answer.body,
        media_type=media_type_essence(answer.content_type),
        headers=answer.headers,
    )


def fetch_strict(client: httpx.Client, url: str) -> bytes:
    """GET ``url``; return the body on 200, else raise DirectoryUnavailableError.

    :func:`fetch_document` without the media type, for a reader that has no use for it.
    """
    return fetch_document(client, url).body


def fetch_soft(client: httpx.Client, url: str) -> bytes | None:
    """Best-effort GET: body on 200, else None.

    It absorbs the same set ``fetch_document`` folds, for the same reason: the host
    comes off untrusted input, so a name httpx cannot encode must yield None rather
    than raise into a caller that promised to contain it.
    """
    try:
        return fetch_strict(client, url)
    except DirectoryUnavailableError:
        return None
