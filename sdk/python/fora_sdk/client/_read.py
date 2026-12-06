"""Reading one answer under a cap, and the transport split the cap protects.

The bound is what stops a peer spending the caller's memory on its behalf, and on three
of the legs that peer is a host another party named — an offer-derived Exchange, or a
delivery edge. It has to bound the READ, not report on it afterwards: httpx buffers a
whole response before ``.content`` is available, and it decompresses on the way, so a
check against an already-materialised body is a measurement rather than a limit. Two
hundred kilobytes of gzip expand to two hundred megabytes before such a check can fire.

So every leg streams and stops one byte past the cap. Detected, never truncated:
truncated content that looks whole is worse than a refusal, because the caller has no way
to tell it is incomplete and on the delivery leg has already paid for it.

Streaming alone is NOT enough, which is the part that took a second measurement to see.
``iter_bytes()`` yields the decoded output of one raw read, and the gzip decoder expands a
64 KiB raw chunk in a single unbounded ``zlib.decompress()`` — so a peer that gzips anyway
materialises one chunk far past the cap before the running total can refuse it. Measured at
70 MiB of growth against a 1 MiB cap.

So the client negotiates ``accept-encoding: identity`` and REFUSES a coding it did not ask
for. That check, not the running total, is what makes the bound hold at any chunk size: a
coding on the response is the peer breaking a negotiation it answered. It also keeps the
three languages reading the same answer — undici does not decode a content coding, so a
client that accepted one would be handed octets it then blamed the peer for.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from fora_sdk.refusal import RefusalError
from fora_sdk.resolvers._fetch import formed_request
from fora_sdk.resolvers._ssrf import SsrfError as _SsrfError
from fora_sdk.resolvers._ssrf import require_https as _require_https

from ._call import as_call_error
from .errors import CallError, CallErrorFields, CallErrorKind

if TYPE_CHECKING:
    from collections.abc import Mapping

    import httpx

    from . import _planning

#: Asks the peer for no content coding. See the module docstring.
IDENTITY_ENCODING = MappingProxyType({"accept-encoding": "identity"})


def refuse_if_closed(op: str, *transports: Any) -> None:
    """A call on a client that has been closed is the caller's own mistake, and it is
    still a call that did not happen, so it is reported the way every other one is: a
    ``CallError`` that was not sent. httpx raises a bare RuntimeError here, which is not a
    failure this package says it raises. ``transports`` are the httpx clients the call
    could use, sync or async."""
    if any(t.is_closed for t in transports):
        raise CallError(CallErrorKind.NOT_SENT, op, cause="the client has been closed")


def require_dialable_scheme(op: str, url: str) -> None:
    """Refuse a URL this SDK will not dial, before the transport is reached.

    ABOVE the transport rather than inside it, and that placement is the whole point. The
    scheme policy lives in ``_SchemeGuardTransport``, which a caller REPLACES when they pass
    their own client — deliberately, since an injected client carries both legs. So the
    check that keeps a signature off plaintext cannot live only there: measured, an injected
    client sent a signed usage report to ``http://issuer.test`` with the signature header
    attached.

    Applied to every leg, because every leg signs or presents a proof: the home Exchange, the
    Broker, the catalog and the operator plane as well as the offer-derived RPC legs and the
    delivery fetch. Only the scheme is held to https. The ADDRESS of a configured origin stays
    the operator's, who chose it, and only the legs whose host another party named run over
    the address-guarded transport.

    One owner for the rule: the https-only predicate is the resolvers' own, imported
    rather than restated, and nothing relaxes it.

    The refusal names the scheme and never the URL — a delivery URL's query IS a
    credential — and reports UNREACHABLE, matching what the guard's own refusal reports
    once it is typed, and what Go answers when the same check fires inside its
    RoundTripper (``peerleg.RequireHTTPS``, under the signer).

    The URL is built into a request first, as the send will build it, so a host httpx
    cannot build (a malformed ``xn--`` A-label, an authority it cannot parse) is refused
    here with ``malformed_url``, also UNREACHABLE, rather than escaping the send as a raw
    ``ValueError``. Its message names the error's type and never the URL.
    """
    try:
        scheme = formed_request(url).url.scheme
    except RefusalError as refusal:
        cause = f"url is unparseable: {type(refusal.__cause__).__name__}"
        raise CallError(CallErrorKind.UNREACHABLE, op, cause=cause) from refusal
    try:
        _require_https(scheme)
    except _SsrfError as exc:
        raise CallError(CallErrorKind.UNREACHABLE, op, cause=str(exc)) from exc


def over_cap(
    op: str,
    max_bytes: int,
    status: int | None = None,
    headers: httpx.Headers | None = None,
) -> CallError:
    """The refusal for an answer past its cap."""
    return CallError(
        CallErrorKind.TOO_LARGE,
        op,
        CallErrorFields(status=status, headers=headers),
        cause=f"body exceeds the {max_bytes} byte cap",
    )


def refuse_unrequested_encoding(op: str, response: httpx.Response) -> None:
    """Refuse a response carrying a content coding the client did not ask for.

    Every leg sends ``accept-encoding: identity``, so a coding here is the peer answering a
    negotiation and then ignoring it. It is refused BEFORE the body is read, because that
    is the only bound that holds at any chunk size: the decoder expands a whole raw read at
    once, so a running total over decoded chunks can be overshot by however much one chunk
    happens to inflate to.

    ``identity`` itself is not a coding, and neither is an absent header.
    """
    coding = (response.headers.get("content-encoding") or "").strip().lower()
    if coding in ("", "identity"):
        return
    raise CallError(
        CallErrorKind.MALFORMED,
        op,
        CallErrorFields(status=response.status_code, headers=response.headers),
        cause=f"peer answered with content-encoding {coding!r} after being asked for "
        "identity; a coding this client did not negotiate cannot be read under a bound",
    )


def decode_body(chunks: list[bytes]) -> str:
    """Join what was read into the text the decode step parses."""
    return b"".join(chunks).decode("utf-8", errors="replace")


def rpc_stream_args(plan: _planning.Plan) -> dict[str, Any]:
    """The keyword arguments of the streamed POST that sends one plan. Redirects are never
    followed, and the body is the plan's own."""
    return {
        "content": plan.body,
        "headers": rpc_headers(plan),
        "timeout": plan.timeout,
        "follow_redirects": False,
    }


def delivery_stream_args(headers: Mapping[str, str], timeout: float) -> dict[str, Any]:
    """The keyword arguments of the streamed GET of a delivery URL.

    Redirects are REFUSED. Following one would either replay a proof bound to the old URL,
    which the edge's own check rejects, or hand a fresh proof of possession of the agent's
    key to whatever host the first hop named.
    """
    return {
        "headers": {**headers, **IDENTITY_ENCODING},
        "timeout": timeout,
        "follow_redirects": False,
    }


def refuse_redirect(response: httpx.Response, op: str) -> None:
    """Refuse a 3xx on a delivery leg.

    A 3xx reached this client only because the dial refused to follow it, so it is a server
    that did not answer rather than one that declined — the class every failure taxonomy
    here already documents for a redirect. Checked BEFORE the refusal reader, which would
    otherwise promote a token out of the redirect body.
    """
    if response.is_redirect:
        raise CallError(
            CallErrorKind.UNREACHABLE,
            op,
            CallErrorFields(status=response.status_code, headers=response.headers),
            cause="peer answered with a redirect, which this client does not follow",
        )


def rpc_failure(op: str, exc: httpx.HTTPError | _SsrfError) -> CallError:
    """The typed failure of a transport error on an RPC leg.

    The guard's refusal is an OSError, not an httpx error, so it would otherwise escape
    untyped and break the contract this package states. It is UNREACHABLE, not NOT_SENT,
    because that is what the oracle answers: in Go the same refusal comes out of the
    RoundTripper, so the client reads it as a dial that did not happen — measured, not
    assumed. Nothing was sent either way, and a caller who retries gets the identical
    refusal.
    """
    if isinstance(exc, _SsrfError):
        return CallError(CallErrorKind.UNREACHABLE, op, cause=str(exc))
    return as_call_error(op, exc)


def rpc_headers(plan: _planning.Plan) -> dict[str, str]:
    """The plan's own headers plus the encoding request every leg makes."""
    return {**plan.headers, **IDENTITY_ENCODING}


def guarded_leg(plan: _planning.Plan) -> bool:
    """Whether this plan dials a host another party named.

    Mirrors the Go client's split: a second, address-guarded transport carries the
    offer-derived legs, and the configured home Exchange keeps a plain one. An operator
    that points the SDK at a private origin chose that address; an offer that names one
    did not.
    """
    return plan.guarded


def bounded_chunks(op: str, max_bytes: int, response: httpx.Response) -> _Bounded:
    """An accumulator for ``response``'s body that refuses at the first byte past the cap.

    The refusal keeps the answer's status and header fields, as every failure built from
    an answer does.
    """
    return _Bounded(
        op=op, max_bytes=max_bytes, status=response.status_code, headers=response.headers
    )


class _Bounded:
    """Collects a streamed body, raising as soon as it is one byte too long.

    Shared by the async and the blocking faces: only the iteration differs between them,
    and the rule must not.
    """

    __slots__ = ("_chunks", "_headers", "_max", "_op", "_status", "_total")

    def __init__(self, *, op: str, max_bytes: int, status: int, headers: httpx.Headers) -> None:
        self._op = op
        self._max = max_bytes
        self._status = status
        self._headers = headers
        self._chunks: list[bytes] = []
        self._total = 0

    def add(self, chunk: bytes) -> None:
        self._total += len(chunk)
        if self._total > self._max:
            raise over_cap(self._op, self._max, self._status, self._headers)
        self._chunks.append(chunk)

    @property
    def chunks(self) -> list[bytes]:
        return self._chunks

    def text(self) -> str:
        return decode_body(self._chunks)

    def body(self) -> bytes:
        return b"".join(self._chunks)
