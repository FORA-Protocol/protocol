"""The Connect-unary JSON call, everything about it that is not IO.

Every FORA RPC is unary, so a Connect-unary JSON client is the whole protocol rather than
a subset of it: ``POST /fora.v1.<Service>/<Method>`` with a JSON body. Full Connect
framing exists for streaming, which FORA has none of and would never use, and it would
drag in a protobuf binary codec this SDK deliberately does not have — the Pydantic
decision makes this client JSON-only by design, not by omission.

This module holds the parts BOTH faces share: the URL, the header set, the signing, the
request check, and reading an answer. The async client and the sync facade differ only in
which httpx client sends the bytes, so keeping the rest here is what stops them drifting.

Message shapes are not decided here. Bodies are produced and parsed by the generated
Pydantic models, the same path the canonical proto-JSON round-trip gate already proves
loss-free against Go protojson.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, Protocol

import httpx
from pydantic import ValidationError
from wire.base import JSON_NAME_ALIAS_ERROR

from fora_sdk._jsondepth import _MAX_BODY_DEPTH, _raw_nesting_depth
from fora_sdk.errordetail import error_detail_from
from fora_sdk.wba import SignatureProfileError
from fora_sdk.wire import (
    ConnectProtocolVersion,
    ConnectProtocolVersionHeader,
    ContentTypeJSON,
    RequestIDHeader,
)

from ._strict import refuse_unless_strict, refuse_unless_strict_request
from ._strict_envelope import check_strict_envelope
from .errors import (
    NOT_CANONICAL_WIRE_NAMING,
    CallError,
    CallErrorKind,
    connect_code_from_status,
    kind_of_connect_code,
    malformed,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pydantic import BaseModel

    from fora_sdk.signing_transport import SigningTransport
    from fora_sdk.window import Window

#: Caps the response body a single FORA call will read.
#:
#: A FORA response for a realistic batch is small; the bound is what stops a peer —
#: including one an offer named — spending the caller's memory on its behalf. Mirrors the
#: Go client's DefaultMaxRPCReadBytes.
DEFAULT_MAX_RPC_READ_BYTES = 1 << 20  # 1 MiB

#: Bounds one call, in seconds. A FORA RPC is interactive — something is waiting on the
#: other end — so a request that has not answered by now is more useful as an error than
#: as a hang. Mirrors the Go client's DefaultCallTimeout.
DEFAULT_CALL_TIMEOUT_SEC = 30.0

# The 2xx band. A status outside it is the Connect error envelope, whatever it says.
_HTTP_OK = 200
_HTTP_MULTIPLE_CHOICES = 300


def rpc_url(base_url: str, service: str, method: str) -> str:
    """Join an origin to the Connect unary path.

    The trailing slash is trimmed so a base URL written either way addresses the same
    method — a doubled slash is a different path to some servers and a 404 from them.
    """
    return f"{base_url.rstrip('/')}/{service}/{method}"


#: The pre-signing hook: receives the request the SDK is about to sign and returns the
#: request to sign and send instead. See ``ClientConfig.before_sign``.
BeforeSign = Callable[[httpx.Request], httpx.Request]


@dataclass(frozen=True)
class Answer:
    """One answer as a face's send read it: the status, the body under the read cap, and
    the header fields, which a refusal carries (``CallError.headers``)."""

    status: int
    body: str
    headers: httpx.Headers = field(default_factory=httpx.Headers)


@dataclass(frozen=True)
class RawBody:
    """A request body a verb sends exactly as given — raw mode, chosen per call.

    Pass one to any verb in place of its request (to ``execute`` in place of the offers).
    The verb then fills in nothing — no ``ver``, no ``idempotency_key``, no ``requester``
    — checks nothing about the message, and refuses nothing about it locally. It still
    signs the bytes when a signer is configured, still runs ``before_sign``, still caps
    the read, and still decodes the reply into the verb's response model, strictly when
    the client is strict. It is for a test that must put a message on the wire the SDK
    would never build, and see how the peer answers.

    ``bytes`` are sent verbatim and ``str`` as its UTF-8 bytes; any other value is
    serialized once, as compact JSON. A verb that routes by the message — a usage report,
    a dispute, a registration, an account-status read — still reads the destination from
    the body's ``exchange`` member and resolves it as usual, because the address a signed
    call goes to is not a property of the message under test. A body with no usable
    ``exchange`` is refused as not sent: there is nothing to dial.
    """

    body: Any

    def encoded(self, op: str) -> bytes:
        """The bytes the call sends."""
        if isinstance(self.body, bytes):
            return self.body
        if isinstance(self.body, str):
            return self.body.encode()
        try:
            return json.dumps(self.body, separators=(",", ":")).encode()
        except (TypeError, ValueError) as exc:
            raise malformed(op, exc) from exc

    def parsed(self) -> dict[str, Any]:
        """The body as a JSON object, or ``{}`` when it is not one.

        Read only for what the SDK still needs from a raw call: the destination of a
        routed verb, and the URIs a flat discovery answer is attributed to.
        """
        if isinstance(self.body, dict):
            return self.body
        raw = self.body.encode() if isinstance(self.body, str) else self.body
        if not isinstance(raw, bytes):
            return {}
        try:
            value = json.loads(raw)
        except (ValueError, RecursionError):
            return {}
        return value if isinstance(value, dict) else {}


class SigningSettings(Protocol):
    """The signing knobs ``prepare`` reads. ``ClientConfig`` satisfies it as it stands."""

    signer: SigningTransport | None
    request_id: Callable[[], str] | None
    sign_window: Window | None
    before_sign: BeforeSign | None


def prepare(
    op: str,
    url: str,
    message: Any,
    settings: SigningSettings,
) -> tuple[bytes, dict[str, str]]:
    """Render one request to the bytes that are both signed and sent.

    Serialized ONCE: RFC 9530 Content-Digest covers the exact octets, so re-rendering
    between signing and sending would produce a digest for a body the peer never received.
    """
    if isinstance(message, RawBody):
        body = message.encoded(op)
    else:
        try:
            body = json.dumps(message, separators=(",", ":")).encode()
        except (TypeError, ValueError) as exc:
            raise malformed(op, exc) from exc
    headers = {
        "content-type": ContentTypeJSON,
        ConnectProtocolVersionHeader: ConnectProtocolVersion,
    }
    # Stamped BEFORE the signature so the covered headers are written last and nothing
    # here can be mistaken for part of the proof. The correlation id is not covered and is
    # not meant to be: it identifies the request in two sets of logs, it authorises
    # nothing.
    if settings.request_id is not None:
        headers[RequestIDHeader] = settings.request_id()
    if settings.before_sign is not None:
        body, headers = _apply_before_sign(op, url, body, headers, settings.before_sign)
    if settings.signer is not None:
        try:
            signed = settings.signer.sign_outbound(
                method="POST", url=url, body=body, authorization="", window=settings.sign_window
            )
        except SignatureProfileError as exc:
            # The signer refused the request before anything was sent: no Signature-Agent
            # origin configured, a value that is not an https origin, a window longer than
            # the profile allows, an unusable nonce, or a Signature-Agent that cannot take
            # another member. Each is a malformed call, never a peer that did not answer.
            raise malformed(op, exc) from exc
        except Exception as exc:  # custody can fail any way it likes
            # NOT_SIGNABLE, matching what the content leg answers for the same missing
            # holder: a caller branching on the kind sees one condition under one class,
            # whichever verb met it first.
            raise CallError(CallErrorKind.NOT_SIGNABLE, op, cause=exc) from exc
        if settings.before_sign is not None:
            # The signer owns every header it emits. Derived from what it emitted, not
            # listed, so the refused set cannot drift from the signer.
            owned = {name.lower() for name in signed.headers}
            clash = sorted(name for name in headers if name.lower() in owned)
            if clash:
                raise malformed(op, f"before_sign set headers the signer owns: {clash}")
        headers.update(signed.headers)
    return body, headers


# Headers httpx computes from the request itself. A hook's request carries them, and a
# patched body would otherwise travel with a stale length.
_TRANSPORT_HEADERS = frozenset({"host", "content-length"})


def _apply_before_sign(
    op: str, url: str, body: bytes, headers: dict[str, str], hook: BeforeSign
) -> tuple[bytes, dict[str, str]]:
    """Hand the request to the caller's hook; return the body and headers it chose.

    The request object exists only for this call. The method and URL stay the ones the
    SDK planned: the address checks and the routing were decided on them.
    """
    request = httpx.Request("POST", url, content=body, headers=headers)
    try:
        returned = hook(request)
        if not isinstance(returned, httpx.Request):
            raise malformed(op, "before_sign must return an httpx.Request")
        # Read inside the guard: a request whose body cannot be read synchronously is a
        # hook failure, refused like the others rather than escaping as an httpx error.
        new_body = returned.read()
    except CallError:
        raise
    except Exception as exc:  # the hook is caller code and may fail any way it likes
        raise malformed(op, exc) from exc
    if returned.method != "POST" or returned.url != httpx.URL(url):
        raise malformed(op, "before_sign must not change the request method or URL")
    kept = {
        name: value
        for name, value in returned.headers.items()
        if name.lower() not in _TRANSPORT_HEADERS
    }
    return new_body, kept


#: Whether a request is checked against its generated model before it is signed and sent.
#: ``"strict"`` is the default; a caller that means to probe a server with a deliberately
#: invalid message turns it off.
#:
#: DELIBERATELY STRICTER THAN GO, which defaults to ValidationOff. These two SDKs are the
#: ones handed to external partners, so catching a missing recipient or idempotency key
#: before anything is signed is worth more here than matching the oracle's default. It
#: costs nothing in safety: the Exchange enforces the same rules whatever this says, and
#: the answer coming back is validated either way.
#:
#: And it is a SMALLER check than the Go client's, not an equal one — see
#: :func:`validate_request`, which says so about the same rule.
Validation = Literal["strict", "off"]


def validate_request(
    op: str,
    message: Any,
    model: type[BaseModel],
    validation: Validation,
    *,
    strict_requests: bool,
) -> None:
    """Refuse a request the protocol would reject anyway, before it costs a signature and
    a round trip.

    The check is FIELD-level, which is what the generated model carries: the cross-field
    CEL rules stay server-authoritative, so this is a smaller check than the Go client's
    protovalidate interceptor, not an equal one. What it does catch is the common case — a
    required recipient or idempotency key left unset — where the server's only possible
    answer is a refusal.

    The validated value is DISCARDED and the caller's own object is what gets sent: a
    parse fills declared defaults, and sending those would put fields on the wire the
    caller never set.

    ``strict_requests`` (``ClientConfig.strict_requests``) adds the strict contract on top,
    whatever ``validation`` says: the published strict JSON Schema of the request, which
    refuses an unknown member at any depth and names it, and the cross-field rules. It runs
    on the fully stamped message, so what it passes is what gets signed.
    """
    if validation != "off":
        try:
            model.model_validate(message)
        except ValidationError as exc:
            raise _schema_failure(
                op, exc, "request failed its generated schema; the server could only refuse it"
            ) from exc
    if strict_requests:
        refuse_unless_strict_request(op, model, message)


def decode_with_raw(
    op: str,
    status: int,
    body: str,
    model: type[BaseModel],
    *,
    strict: bool = False,
    headers: Mapping[str, str] | None = None,
) -> tuple[Any, dict[str, Any]]:
    """Decode one answer and hand back the RAW object beside the parsed message.

    Discovery needs both and they must be the same read: the parse is the GATE — it proves
    the answer well formed and its field names canonical — while offer verification has to
    run over what the responder actually sent, because a parse fills declared defaults and
    a signature covers no such thing. Parsing the body twice would be a second read of the
    same bytes for no gain.
    """
    _refuse_redirect(op, status, headers)
    payload = _parse_json(op, status, body, headers)
    _refuse_error_answer(op, status, body, payload, strict=strict, headers=headers)
    parsed = _validate(op, payload, model, strict=strict)
    return parsed, payload if isinstance(payload, dict) else {}


def decode(
    op: str,
    status: int,
    body: str,
    model: type[BaseModel],
    *,
    strict: bool = False,
    headers: Mapping[str, str] | None = None,
) -> Any:
    """Turn one answer into a parsed message, or raise the typed failure.

    A non-2xx is the Connect error envelope ``{code, message, details}``. The typed reason
    rides in ``details``, which :func:`~fora_sdk.errordetail.error_detail_from` reads:
    each entry's binary ``value`` first, and the lowerCamelCase ``debug`` projection
    connect-go emits beside it only when the value is absent.

    ``strict`` also refuses a success answer carrying an unknown field or breaking a
    cross-field rule (see :func:`fora_sdk.strict.check_strict`), and an error
    answer whose envelope or ErrorDetail the contract does not accept (see
    :func:`fora_sdk.client._strict_envelope.check_strict_envelope`).

    ``headers`` are the answer's header fields. Every failure built from the answer is
    handed them, and :class:`CallError` keeps them only for an error status.
    """
    _refuse_redirect(op, status, headers)
    payload = _parse_json(op, status, body, headers)
    _refuse_error_answer(op, status, body, payload, strict=strict, headers=headers)
    return _validate(op, payload, model, strict=strict)


_HTTP_MULTIPLE_CHOICES_END = 400


def _refuse_redirect(op: str, status: int, headers: Mapping[str, str] | None = None) -> None:
    """A 3xx is a server that did not answer, not one that declined.

    Every leg refuses to follow a redirect, so one reaching a reader means the call did not
    happen — and there is nothing in a redirect body to interpret. Unconditional on purpose:
    a 302 carrying a Connect envelope would otherwise be read as the peer's own verdict, and
    connect-go has no answer to mirror here because its transport follows redirects and
    never surfaces one.
    """
    if _HTTP_MULTIPLE_CHOICES <= status < _HTTP_MULTIPLE_CHOICES_END:
        raise CallError(
            CallErrorKind.UNREACHABLE,
            op,
            status=status,
            cause="peer answered with a redirect, which this client does not follow",
            headers=headers,
        )


def _refuse_error_answer(
    op: str,
    status: int,
    body: str,
    payload: Any,
    *,
    strict: bool,
    headers: Mapping[str, str] | None = None,
) -> None:
    """Raise the typed failure a non-2xx answer is; return on a 2xx.

    Under ``strict`` the envelope is checked first, and a refusal keeps the Connect code
    the lenient read reports, the status and the answer's header fields. An empty body is
    not an envelope — the lenient read takes it as one naming no code — so it is
    classified by its status in either mode, like a body that is not JSON, which never
    reaches here.
    """
    if _HTTP_OK <= status < _HTTP_MULTIPLE_CHOICES:
        return
    error = _connect_envelope_error(op, status, payload, headers)
    if strict and body.strip():
        check_strict_envelope(op, status, payload, error.code, headers=headers)
    raise error


def _validate(op: str, payload: Any, model: type[BaseModel], *, strict: bool = False) -> Any:
    if strict:
        refuse_unless_strict(op, model, payload)
    try:
        return model.model_validate(payload)
    except ValidationError as exc:
        raise _schema_failure(op, exc, "peer answer failed its generated schema") from exc


def _schema_failure(op: str, exc: ValidationError, summary: str) -> CallError:
    """Name what a generated model refused.

    The wire policy — the lowerCamelCase ``json_name`` alias is out of contract, at every
    depth — belongs to the schemas, so it lives with them on :class:`wire.base.WireModel`
    and this tier only says what its refusal MEANS to a caller. Recognised by the error
    ``type`` the validator raises rather than by its message, so the wording stays free to
    change.
    """
    if any(err.get("type") == JSON_NAME_ALIAS_ERROR for err in exc.errors()):
        return CallError(
            CallErrorKind.MALFORMED, op, reason=NOT_CANONICAL_WIRE_NAMING, cause=str(exc)
        )
    return malformed(op, summary)


def _parse_json(op: str, status: int, body: str, headers: Mapping[str, str] | None = None) -> Any:
    # Depth BEFORE the parse, because ``json.loads`` descends recursively and aborts on a
    # deep document by raising ``RecursionError`` — which is not a ``ValueError``, so the
    # handler below never saw it, and not a failure this package says it raises. A 40 KB
    # body, far under the read cap, threw an untyped exception out of every verb, on the
    # success path as well as the error path.
    #
    # A check placed after the parse would be reached only by documents harmless enough to
    # parse. The scan is lexical and shared with the registration-schema compiler, which
    # documents the same trap; counting needs no recursion.
    if _raw_nesting_depth(body.encode("utf-8", errors="replace")) > _MAX_BODY_DEPTH:
        raise CallError(
            CallErrorKind.MALFORMED,
            op,
            status=status,
            cause=f"answer nests deeper than {_MAX_BODY_DEPTH} containers",
            headers=headers,
        )
    try:
        return json.loads(body or "{}")
    except ValueError as exc:
        # A non-2xx body that is not JSON did not come from the service: it is a gateway,
        # a proxy or a load balancer answering for it. The STATUS is then the only thing
        # that classifies it, which is what connect-go does with the same answer — and
        # calling a momentary 502 malformed would put a retryable outage in the "this peer
        # is broken" class. A 2xx that is not JSON is a different thing: the service
        # claimed to answer and did not, which IS malformed.
        if not _HTTP_OK <= status < _HTTP_MULTIPLE_CHOICES:
            code = connect_code_from_status(status)
            raise CallError(
                kind_of_connect_code(code),
                op,
                status=status,
                reason=code,
                cause=exc,
                code=code,
                headers=headers,
            ) from exc
        raise CallError(
            CallErrorKind.MALFORMED, op, status=status, cause=exc, headers=headers
        ) from exc


def _connect_envelope_error(
    op: str, status: int, payload: Any, headers: Mapping[str, str] | None = None
) -> CallError:
    envelope = payload if isinstance(payload, dict) else {}
    code = envelope.get("code")
    code = code if isinstance(code, str) else ""
    # An envelope carrying no code is not a verdict the peer reached, so the STATUS decides
    # the class — which is what connect-go does with the same answer. Reporting a draining
    # gateway's 503 as a refusal tells a caller not to retry a usage report that would
    # succeed a moment later.
    if not code:
        code = connect_code_from_status(status)
    message = envelope.get("message")
    detail = error_detail_from(envelope)
    return CallError(
        kind_of_connect_code(code),
        op,
        status=status,
        # The peer's own token, which is the Connect code here. A caller that wants more
        # than the class reads the typed detail.
        reason=code or None,
        detail=detail,
        # The one site that fills peer_message, because this is the one site holding a
        # detail the PEER emitted. Every other CallError leaves it empty — including the
        # content leg, whose detail this SDK writes itself.
        peer_message=detail.message if detail is not None and detail.message else "",
        cause=message if isinstance(message, str) else None,
        code=code,
        headers=headers,
    )


def as_call_error(op: str, exc: BaseException) -> CallError:
    """Classify a failure the transport raised. An already-classified CallError passes
    through; anything else is a peer that did not answer."""
    if isinstance(exc, CallError):
        return exc
    return CallError(CallErrorKind.UNREACHABLE, op, cause=exc)
