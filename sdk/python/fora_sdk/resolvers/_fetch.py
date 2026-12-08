"""The reads the fetching resolvers share: one bounded GET and its fail-closed taxonomy.

A read takes the client it is given, guarded or not (:mod:`fora_sdk.resolvers._http`
builds those), and owns its own bounds whatever that client is: https on the first URL
and on every redirect hop, at most five hops and none that carries credentials, a body
cap, one wall-clock deadline for the whole read, and the status→body taxonomy the
resolvers rely on, where every transport failure and every non-200 is an outage, never a
valid empty document. The read follows a redirect itself, one send per hop with the
client's own following off, so a client whose redirect policy is looser than the SDK's
(httpx follows twenty, and http) changes none of it. The address check and TLS trust are
the client's.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import httpx

from fora_sdk.refusal import RefusalError
from fora_sdk.resolvers import _redirects, _ssrf
from fora_sdk.resolvers.errors import (
    DirectoryUnavailableError,
    DocumentNotFoundError,
    RedirectRefusedError,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_MAX_DOC_BYTES = 1 << 20  # 1 MiB — well-known documents are small
_HTTP_OK = 200
_HTTP_NOT_FOUND = 404
_HTTP_REDIRECTS = range(300, 400)
#: The statuses whose ``Location`` a read follows, the ones httpx and net/http follow.
_FOLLOWED = frozenset({301, 302, 303, 307, 308})

# Overall wall-clock budget for ONE guarded GET. httpx's timeout is PER-PHASE
# (connect / read / write / pool) and does NOT cover the getaddrinfo the guarded
# backend runs before handing off to httpcore, so a slow or hostile DNS answer
# could otherwise pin a Resolve call or the revocation poller with no total bound.
# This caps the whole operation, every redirect hop included: the blocking work runs in a
# daemon thread the caller abandons on timeout (see _call_with_deadline), so a stuck
# getaddrinfo leaks a harmless daemon thread rather than blocking forever. Generous vs
# _http._TIMEOUT_S so a genuinely slow-but-alive fetch is not cut, yet the
# previously-unbounded resolution now has a ceiling.
_TOTAL_FETCH_DEADLINE_S = 30.0


def _call_with_deadline(fn: Callable[[], _Answer], deadline_s: float, url: str) -> _Answer:
    """Run ``fn`` under an OVERALL wall-clock budget and return its result.

    The blocking work (getaddrinfo + the httpx stream) runs in a DAEMON thread; if
    it has not finished within ``deadline_s`` the caller returns with a
    ``TimeoutError`` (an ``OSError``, so it flows through fetch_document/fetch_soft's
    transport-failure arms) and the stuck thread is abandoned — a hostile DNS /
    origin cannot pin the caller past the budget. A daemon thread never blocks
    interpreter exit, so an abandoned getaddrinfo leaks harmlessly.
    """
    outcome: list[_Answer | Exception] = []
    done = threading.Event()

    def _worker() -> None:
        try:
            outcome.append(fn())
        except Exception as exc:  # captured and re-raised on the caller thread
            outcome.append(exc)
        finally:
            done.set()

    threading.Thread(target=_worker, daemon=True).start()
    if not done.wait(deadline_s):
        raise TimeoutError(f"guarded fetch exceeded {deadline_s}s budget for {url}")
    result = outcome[0]
    if isinstance(result, Exception):
        raise result
    return result


@dataclass(frozen=True)
class _Answer:
    status: int
    body: bytes
    content_type: str | None
    headers: dict[str, str] = field(default_factory=dict)
    #: The ``Location`` of a 3xx a read follows, ``None`` for any other answer and for a 3xx
    #: that names no target.
    location: str | None = None


class _TooLargeError(OSError):
    """A document past ``_MAX_DOC_BYTES``. An ``OSError`` so it leaves through the same
    transport-failure arm as every other way a fetch can fail: a document the reader
    did not read whole is a document it did not read."""


def formed_request(url: str, client: httpx.Client | None = None) -> httpx.Request:
    """The GET request for ``url``, built as ``client`` builds one (its timeouts included),
    or as httpx builds one bare when there is no client.

    A URL that does not form a request raises the ``malformed_url`` refusal, caused by
    httpx's error, and nothing is dialled. httpx raises ``InvalidURL`` for an authority it
    cannot parse, and a ``ValueError`` while it builds the request for a host it cannot
    encode: a malformed ``xn--`` A-label makes ``URL.host`` raise ``idna.IDNAError``. A
    label over 63 characters builds, and a guarded client refuses it at the dial instead,
    as a name it cannot resolve. ``TypeError`` is a URL that is not a string.
    """
    try:
        return httpx.Request("GET", url) if client is None else client.build_request("GET", url)
    except (httpx.InvalidURL, ValueError, TypeError) as exc:
        raise _ssrf.malformed_url(exc) from exc


def _stream_bounded(client: httpx.Client, request: httpx.Request) -> _Answer:
    """Send the GET ``request`` once, following nothing; the body bounded to
    ``_MAX_DOC_BYTES``.

    Streams so a hostile origin cannot force an unbounded read, and REFUSES a body past
    the cap rather than truncating it: a truncated document that happens to decode is
    worse than a refusal, and a truncated license document would be reported as a
    digest mismatch it is not. A non-2xx returns an empty body for the caller to
    classify, a followed redirect's ``Location`` with it. httpx owns status handling,
    never redirects: a non-2xx is an ordinary response, never a crash.
    """
    resp = client.send(request, stream=True, follow_redirects=False)
    try:
        content_type = resp.headers.get("content-type")
        if resp.status_code != _HTTP_OK:
            location = resp.headers.get("location") or None
            followed = resp.status_code in _FOLLOWED and location is not None
            return _Answer(
                resp.status_code, b"", content_type, location=location if followed else None
            )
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
    finally:
        resp.close()


def _next_hop(
    client: httpx.Client, request: httpx.Request, location: str, hops: int
) -> httpx.Request:
    """The request for the redirect ``location`` of ``request``, the ``hops + 1``-th hop,
    or the refusal of it: more than :data:`~fora_sdk.resolvers._ssrf.MAX_REDIRECTS` hops
    (``redirect_refused``), a ``Location`` that does not parse (``malformed_url``), one
    that carries credentials (``redirect_refused``) or is not https (``scheme_refused``)."""
    if hops >= _ssrf.MAX_REDIRECTS:
        raise httpx.TooManyRedirects(
            f"more than {_ssrf.MAX_REDIRECTS} redirects", request=request
        ) from _ssrf.redirect_refusal(f"more than {_ssrf.MAX_REDIRECTS} redirects")
    target = _redirects.parse_location(request, location)
    _redirects.vet_target(request, target)
    return client.build_request("GET", target)


def _read_chain(client: httpx.Client, request: httpx.Request, *, follow: bool) -> _Answer:
    """Read ``request``, and with ``follow`` each redirect it is answered with, one send
    a hop, each hop vetted by :func:`_next_hop`. The answer is the last one: a 3xx a read
    that does not follow was given, or one that names no target."""
    hops = 0
    while True:
        answer = _stream_bounded(client, request)
        if not follow or answer.location is None:
            return answer
        request = _next_hop(client, request, answer.location, hops)
        hops += 1


def _get_bounded(client: httpx.Client, request: httpx.Request, *, follow: bool) -> _Answer:
    """Read ``request`` under the overall wall-clock budget :data:`_TOTAL_FETCH_DEADLINE_S`.

    Wraps :func:`_read_chain` in :func:`_call_with_deadline` so the whole read, every hop
    and the getaddrinfo the guarded backend runs included, which httpx's per-phase
    timeout does not cover, is bounded.
    """
    return _call_with_deadline(
        lambda: _read_chain(client, request, follow=follow),
        _TOTAL_FETCH_DEADLINE_S,
        str(request.url),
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

    The read holds its own rules whatever ``client`` is: ``url`` and every redirect hop
    must be https (``scheme_refused``), at most five hops are followed and none that
    carries credentials (``redirect_refused``), and the body is capped and the whole read
    bounded in time. A transport failure (an ``httpx.HTTPError`` — including a refused
    redirect — or an ``OSError``, which ``SsrfError`` and the over-cap refusal are) or a
    non-200 status is a fail-closed halt: the taxonomy a composite relies on to
    distinguish an outage from an unknown key. A blocked SSRF target surfaces here
    as an outage, never a valid empty doc. The refusal that ended the read is the cause of
    the error, where :func:`fora_sdk.refusal_reason` reads its token.

    The request is built once, by :func:`formed_request`, at the one place every caller
    passes through, rather than by each caller. A URL httpx cannot build into a request
    raises DirectoryUnavailableError from the ``malformed_url`` refusal, before anything
    is dialled. ``url`` is built from a domain that arrives off an UNVERIFIED offer, and
    a wire-valid domain can make httpx raise something that is neither an ``HTTPError``
    nor an ``OSError``: a malformed ``xn--`` A-label makes ``URL.host`` raise
    ``idna.IDNAError``, a ``ValueError``. Leaving it to escape made a single bad exchange
    raise out of a caller that had promised to contain it. An over-long label builds,
    and a guarded client refuses it at the dial with ``address_refused``.

    ``follow_redirects=False`` refuses every redirect: a key directory answers 200 itself,
    because its address is the origin its signer committed to and a redirect would hand
    key lookup to another one. Any 3xx then raises the subclass RedirectRefusedError,
    naming the read and its status and never the Location. A Location httpx cannot parse
    fails inside a client the SDK built before the status is seen, and is a plain
    DirectoryUnavailableError.

    The whole read, every hop included, ends at the 30 second budget; one that outlasts it
    is an outage whose cause is a ``TimeoutError``.
    """
    try:
        request = formed_request(url, client)
        _ssrf.require_https(request.url.scheme)
    except RefusalError as refusal:
        raise DirectoryUnavailableError(f"fetch {url}") from refusal
    try:
        answer = _get_bounded(client, request, follow=follow_redirects)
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
        message = f"status {answer.status} for {url}"
        raise DirectoryUnavailableError(message) from RefusalError("document_unavailable", message)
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
