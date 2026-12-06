"""Reading one answer: the redirect and error refusals, the JSON parse and the model
validation that turn a status and a body into a parsed message or a typed failure.

Split from :mod:`fora_sdk.client._call`, which holds the request half.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError
from wire.base import JSON_NAME_ALIAS_ERROR

from fora_sdk._jsondepth import _MAX_BODY_DEPTH, _raw_nesting_depth
from fora_sdk._wirevalue import str_field
from fora_sdk.errordetail import error_detail_from

from ._strict import refuse_unless_cross_field, refuse_unless_strict
from ._strict_envelope import check_strict_envelope
from .errors import (
    NOT_CANONICAL_WIRE_NAMING,
    CallError,
    CallErrorFields,
    CallErrorKind,
    connect_code_from_status,
    kind_of_connect_code,
    malformed,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pydantic import BaseModel


# The 2xx band. A status outside it is the Connect error envelope, whatever it says.
_HTTP_OK = 200


_HTTP_MULTIPLE_CHOICES = 300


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
            # The Connect code the Go client reports for the same answer.
            CallErrorFields(status=status, reason="unavailable", headers=headers),
            cause="peer answered with a redirect, which this client does not follow",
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
        parsed = model.model_validate(payload)
    except ValidationError as exc:
        raise _schema_failure(op, exc, "peer answer failed its generated schema") from exc
    if not strict:
        # Strict decoding has checked the cross-field rules already; without it they are
        # still checked, because a client reads no answer that breaks the contract.
        refuse_unless_cross_field(op, model, payload, "peer answer breaks the contract")
    return parsed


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
            CallErrorKind.MALFORMED,
            op,
            CallErrorFields(reason=NOT_CANONICAL_WIRE_NAMING),
            cause=str(exc),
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
            CallErrorFields(status=status, headers=headers),
            cause=f"answer nests deeper than {_MAX_BODY_DEPTH} containers",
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
                CallErrorFields(status=status, reason=code, code=code, headers=headers),
                cause=exc,
            ) from exc
        # The Connect code the Go client reports for a 2xx answer it cannot read.
        raise CallError(
            CallErrorKind.MALFORMED,
            op,
            CallErrorFields(status=status, reason="unknown", headers=headers),
            cause=exc,
        ) from exc


def _connect_envelope_error(
    op: str, status: int, payload: Any, headers: Mapping[str, str] | None = None
) -> CallError:
    envelope = payload if isinstance(payload, dict) else {}
    code = str_field(envelope, "code")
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
        CallErrorFields(
            status=status,
            reason=code or None,
            detail=detail,
            peer_message=detail.message if detail is not None and detail.message else "",
            code=code,
            headers=headers,
        ),
        cause=message if isinstance(message, str) else None,
    )
