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
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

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
from ._strict import refuse_unless_cross_field, refuse_unless_strict_request
from .errors import (
    CallError,
    CallErrorKind,
    malformed,
)

if TYPE_CHECKING:
    from collections.abc import Callable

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


@dataclass(frozen=True)
class Answer:
    """One answer as a face's send read it: the status, the body under the read cap, and
    the header fields, which a refusal carries (``CallError.headers``)."""

    status: int
    body: str
    headers: httpx.Headers = field(default_factory=httpx.Headers)


class SigningSettings(Protocol):
    """The signing knobs ``prepare`` reads. ``ClientConfig`` satisfies it as it stands."""

    signer: SigningTransport | None
    request_id: Callable[[], str] | None
    sign_window: Window | None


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
        headers.update(signed.headers)
    return body, headers


def validate_request(
    op: str,
    message: Any,
    model: type[BaseModel],
    *,
    strict_requests: bool,
) -> None:
    """Refuse a request the protocol would reject anyway, before it costs a signature and
    a round trip. Every client does, with no way to turn it off.

    The generated model checks the field-level rules, which catches the common case, a
    required recipient or idempotency key left unset, and the proto's cross-field rules are
    applied to the message too, so a request that breaks one is refused here as it is by the
    Exchange. A client that refuses its own message reports it as a MALFORMED
    ``CallError``, as Go reports ``CallMalformed``.

    The validated value is DISCARDED and the caller's own object is what gets sent: a
    parse fills declared defaults, and sending those would put fields on the wire the
    caller never set.

    ``strict_requests`` (``ClientConfig.strict_requests``) adds the strict contract on top:
    the published strict JSON Schema of the request, which refuses an unknown member at any
    depth and names it. It runs on the fully stamped message, so what it passes is what gets
    signed.
    """
    try:
        model.model_validate(message)
    except ValidationError as exc:
        raise _schema_failure(
            op, exc, "request failed its generated schema; the server could only refuse it"
        ) from exc
    if strict_requests:
        refuse_unless_strict_request(op, model, message)
    else:
        refuse_unless_cross_field(op, model, message, "the request breaks the contract")


def as_call_error(op: str, exc: BaseException) -> CallError:
    """Classify a failure the transport raised. An already-classified CallError passes
    through; anything else is a peer that did not answer."""
    if isinstance(exc, CallError):
        return exc
    return CallError(CallErrorKind.UNREACHABLE, op, cause=exc)
