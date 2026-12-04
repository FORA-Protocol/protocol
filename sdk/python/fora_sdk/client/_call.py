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

from fora_sdk.wba import SignatureProfileError
from fora_sdk.wire import (
    ConnectProtocolVersion,
    ConnectProtocolVersionHeader,
    ContentTypeJSON,
    RequestIDHeader,
)

from ._answer import _schema_failure
from ._strict import refuse_unless_strict_request
from .errors import (
    CallError,
    CallErrorKind,
    malformed,
)

if TYPE_CHECKING:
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


def as_call_error(op: str, exc: BaseException) -> CallError:
    """Classify a failure the transport raised. An already-classified CallError passes
    through; anything else is a peer that did not answer."""
    if isinstance(exc, CallError):
        return exc
    return CallError(CallErrorKind.UNREACHABLE, op, cause=exc)
