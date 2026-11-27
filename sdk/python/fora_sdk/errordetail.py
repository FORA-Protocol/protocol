"""reference-implementation ADR-019 ErrorDetail reader + typed detail builders.

Both halves of the contract.

FORA's failure envelope is a typed ``ErrorDetail`` attached to the transport
error: the Connect/gRPC ``Code`` is the coarse class, the ``ErrorDetail`` oneof
carries the precise machine-readable reason. Clients branch on the typed reason,
never on the human ``message`` string.

READ half — an agent-side caller is a CONSUMER of Connect error envelopes from the
Broker / Exchange, so it needs to extract the ``ErrorDetail`` (domain, message,
metadata, and the typed reason if present) from an error and branch on the reason
enum. That is the Python peer of the Go client binding's ``ErrorDetailFrom`` + the
transport-neutral ``helpers.Reason`` accessor (sdk/go/connect + sdk/go/helpers).

WRITE half — the eight typed ``*_detail`` builders below are the Python peers of the
Go ``helpers.*Detail`` constructors (sdk/go/helpers/errordetail.go). Each builds an
``ErrorDetail`` carrying exactly one typed reason oneof block from
``(domain, message, reason)``, mirroring Go one-for-one: the builder sets ONLY the
reason block and omits the reason message's extra sub-fields (``offer_id``,
``rejected_paths``, …) — a caller that needs them, or metadata, mutates the returned
model post-construction, exactly as the Go emitter does. A Python service
now emits the same typed envelope a Go service does; byte-parity of both halves is
gated by ``error-detail-vectors.json``, replayed in Go + Python + TS.

Serialization is delegated to the generated model: ``WireModel.model_dump`` forces
``exclude_none=True`` (proto3 omit-unpopulated) and ``mode="json"`` renders each enum
as its NAME string — the builders never hand-roll field names or enum strings.

The builders emit canonical proto-JSON (snake_case field names, enums as NAME
strings) — the exact shape the generated ``wire.models.ErrorDetail`` Pydantic model
parses, and the form the shared corpora pin. The reader also opens the binary form a
Connect error carries in ``details[].value``, through the table-driven decoder in
:mod:`fora_sdk._errordetail_wire`, and hands its proto-JSON to the same model.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any, cast

from pydantic import ValidationError
from wire.models import (
    CatalogRejectionReason,
    DenialReason,
    DisputeFailureReason,
    DomainVerificationFailureReason,
    ErrorDetail,
    RegistrationFailureReason,
    RequestAuthFailureReason,
    RetrievalAuthFailureReason,
    UsageReportRejectionReason,
)

from fora_sdk._errordetail_wire import WireDecodeError, decode_error_detail_value
from fora_sdk._wire_names import snake_from_json_name

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from enum import Enum

# The fully-qualified proto name Connect stamps on an ErrorDetail transport detail.
ERROR_DETAIL_TYPE = "fora.v1.ErrorDetail"

# The ErrorDetail ``reason`` oneof members, in proto field-number order (the same
# order the Go helpers.Reason accessor walks). Exactly one is populated when a
# typed reason is present; all are ``None`` for a generic transport-class failure.
REASON_FIELDS: tuple[str, ...] = (
    "transaction_denial",
    "catalog_rejection",
    "registration_failure",
    "dispute_failure",
    "domain_verification_failure",
    "retrieval_auth_failure",
    "usage_report_rejection",
    "request_auth_failure",
)


def parse_error_detail(payload: Mapping[str, Any]) -> ErrorDetail:
    """Parse a canonical proto-JSON ErrorDetail object into the generated model.

    ``payload`` is the proto-JSON object (snake_case keys, enums as NAME strings).
    This is the low-level decode the corpus replay exercises and the building block
    of :func:`error_detail_from`.
    """
    return ErrorDetail.model_validate(payload)


def reason(detail: ErrorDetail) -> Enum | None:
    """Return the active typed reason enum, or ``None`` when no reason is set.

    Mirrors the Go ``helpers.Reason`` accessor: it returns the enum member (e.g. a
    ``DenialReason`` / ``RetrievalAuthFailureReason``) for the populated oneof block
    so callers branch on the type + value, never on a string.
    """
    for field in REASON_FIELDS:
        block = getattr(detail, field, None)
        if block is not None:
            return cast("Enum", block.reason)
    return None


# The one ErrorDetail member whose KEYS belong to whoever emitted it rather than to the
# proto: ``metadata`` is a map<string,string>, so a key inside it is data and must reach
# the caller byte-for-byte. Nothing else in the ErrorDetail subtree is a map or a Struct,
# which is what makes a single name enough; the conformance suite holds that fact so a
# future map field cannot quietly widen what the walk below rewrites.
_OPEN_MAP_MEMBERS = frozenset({"metadata"})


def _proto_names(payload: Any) -> Any:
    """Rewrite a lowerCamelCase proto-JSON object into the proto's own field names.

    Connect's error-detail ``debug`` projection is the one place a FORA payload arrives
    in lowerCamelCase, and no server option changes it: connect-go renders it with its
    own protojson codec at default options, inside a method on an unexported type, so the
    snake_case codec a FORA deployment registers reaches the response BODY and not the
    error beside it. The generated ErrorDetail model accepts snake_case only — which is
    the FORA wire — so without this the reason block is silently dropped as an unknown
    key and a refusal the Exchange named precisely reads back as no reason at all.

    Values under an open map keep their keys verbatim: those are the emitter's, not the
    proto's. The rewrite is textual and depends on protojson's spelling being invertible,
    which the conformance suite proves for every field in the contract.

    BOUNDED, because the payload is a peer's and this runs on every non-2xx. Recursing to
    the interpreter's own limit turns a nested object into a ``RecursionError`` raised out
    of a library the caller never invoked, which is not one of the failures this package
    says it raises. A real ErrorDetail nests two deep; the bound is the same 32 the
    protocol already sets for a third party's JSON in ``AccountRegistration.data_schema``,
    so one number covers "how deep may a stranger's document be".
    """
    return _proto_names_bounded(payload, _MAX_DETAIL_DEPTH)


#: How deep a peer's error detail may nest. See :func:`_proto_names`.
_MAX_DETAIL_DEPTH = 32


class _TooDeepError(Exception):
    """A detail payload nested past :data:`_MAX_DETAIL_DEPTH`. Module-private: it never
    reaches a caller, because the reader answers "no detail" instead."""


def _proto_names_bounded(payload: Any, budget: int) -> Any:
    if budget <= 0:
        raise _TooDeepError
    if isinstance(payload, list):
        return [_proto_names_bounded(v, budget - 1) for v in payload]
    if not isinstance(payload, dict):
        return payload
    out: dict[str, Any] = {}
    for key, value in payload.items():
        name = snake_from_json_name(key) if isinstance(key, str) else key
        out[name] = value if name in _OPEN_MAP_MEMBERS else _proto_names_bounded(value, budget - 1)
    return out


def error_detail_from(err: Mapping[str, Any] | Iterable[Any]) -> ErrorDetail | None:
    """Extract the first FORA ErrorDetail from a Connect error (or its details).

    ``err`` is either a Connect error object (a mapping carrying a ``details``
    array) or the details iterable itself. Each detail entry is the Connect wire
    form ``{"type": "fora.v1.ErrorDetail", "value": ..., "debug": ...}``. Returns
    ``None`` when ``err`` carries no ErrorDetail — the Python analog of the Go
    ``(detail, false)``.

    ``value`` is read FIRST: it is the binary ErrorDetail itself, base64-encoded, and the
    authoritative copy — Go reads nothing else. It is decoded by the table-driven reader
    in :mod:`fora_sdk._errordetail_wire`, so this SDK needs no protobuf runtime. ``debug``
    is a projection connect-go adds for JSON readers, and it is read only when ``value``
    is ABSENT. A ``value`` that is present but does not decode makes the entry unreadable:
    its ``debug`` is not read in its place, because a projection that disagrees with an
    unreadable original is not evidence of anything, and Go would report no detail for the
    same entry. A ``value`` already decoded to an object — which only a caller that owns a
    binary codec can supply — is read as proto-JSON.

    ``debug`` and an object ``value`` are read through :func:`_proto_names`, because
    ``debug`` arrives lowerCamelCase and an object ``value`` may be either. A snake_case
    object passes through it unchanged.
    """
    details = err.get("details", ()) if isinstance(err, dict) else err
    if isinstance(details, (str, bytes)) or not isinstance(details, Iterable):
        # `details` is the peer's. A value that is not a list of entries carries no detail,
        # and iterating it would raise TypeError out of a reader that promises a value.
        return None
    for entry in details:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") != ERROR_DETAIL_TYPE:
            continue
        try:
            payload = _entry_payload(entry)
            if payload is None:
                continue
            return parse_error_detail(payload)
        except (ValidationError, _TooDeepError, WireDecodeError):
            # A detail entry that does not decode is not an answer, and it came from a
            # peer that just refused the call — so it is exactly where a hostile one puts
            # something malformed. Raising here would replace the typed failure the caller
            # is about to receive with an untyped one from a library it never called.
            #
            # The scan CONTINUES rather than giving up: `details` is a list, an entry that
            # does not decode says nothing about the next, and the TypeScript twin has
            # always kept looking.
            continue
    return None


def _entry_payload(entry: dict[str, Any]) -> dict[str, Any] | None:
    """The proto-JSON object one details entry carries, or ``None`` when it carries none."""
    value = entry.get("value")
    if isinstance(value, str):
        return decode_error_detail_value(value)
    if isinstance(value, dict):
        payload: Any = value
    elif value is None:
        payload = entry.get("debug")
    else:
        return None
    if not isinstance(payload, dict):
        return None
    normalized: dict[str, Any] = _proto_names(payload)
    return normalized


def _reason_detail(
    domain: str,
    message: str,
    reason_field: str,
    reason: Enum,
    extra: dict[str, Any] | None = None,
) -> ErrorDetail:
    """Build an ErrorDetail carrying exactly one typed reason oneof block.

    The single place the WRITE half constructs the generated model — the analogue of
    Go's private ``base()`` plus a oneof assignment. Construction goes through
    ``ErrorDetail.model_validate`` (the same generated-model surface the READ half's
    :func:`parse_error_detail` uses), so the generated schema owns field names, enum
    coercion, and — via :meth:`WireModel.model_dump` — the canonical proto-JSON.

    ``extra`` merges additional members into the reason block; only
    :func:`registration_failure_detail` passes it, for the per-member detail its
    reason is useless without. Every other reason message's sub-fields
    (``offer_id``, ``restriction_mismatches``, ``rejected_paths``, …) and
    ``metadata`` stay omitted, mirroring the Go builders — a caller that needs them
    mutates the returned model post-construction.
    """
    block: dict[str, Any] = {"reason": reason}
    if extra:
        block.update(extra)
    return ErrorDetail.model_validate({"domain": domain, "message": message, reason_field: block})


def transaction_denial_detail(domain: str, message: str, reason: DenialReason) -> ErrorDetail:
    """Build an ErrorDetail carrying a typed DenialReason (ExecuteTransaction denial).

    Python peer of Go ``helpers.TransactionDenialDetail``.
    """
    return _reason_detail(domain, message, "transaction_denial", reason)


def retrieval_auth_failure_detail(
    domain: str, message: str, reason: RetrievalAuthFailureReason
) -> ErrorDetail:
    """Build an ErrorDetail carrying a typed RetrievalAuthFailureReason.

    Python peer of Go ``helpers.RetrievalAuthFailureDetail`` (signed-URL /
    proof-of-possession check failed).
    """
    return _reason_detail(domain, message, "retrieval_auth_failure", reason)


def catalog_rejection_detail(
    domain: str, message: str, reason: CatalogRejectionReason
) -> ErrorDetail:
    """Build an ErrorDetail carrying a typed CatalogRejectionReason.

    Python peer of Go ``helpers.CatalogRejectionDetail``.
    """
    return _reason_detail(domain, message, "catalog_rejection", reason)


def registration_failure_detail(
    domain: str,
    message: str,
    reason: RegistrationFailureReason,
    field_errors: Sequence[Mapping[str, str]] | None = None,
) -> ErrorDetail:
    """Build an ErrorDetail carrying a typed RegistrationFailureReason.

    Python peer of Go ``helpers.RegistrationFailureDetail`` (agent/provider
    registration refused).

    ``field_errors`` carries the offending ``registration_data`` members when the
    reason is ``REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA`` — each a
    ``{"path", "error"}`` mapping, ``path`` an RFC 6901 JSON Pointer relative to
    ``registration_data`` (``""`` addresses the whole object). It is optional
    rather than positional so the six reasons that carry no per-member detail keep
    the three-argument call, matching Go's variadic. Passing it with any other
    reason is a caller error — the field's contract says the list is empty then.
    """
    extra = None
    if field_errors:
        # An empty path is "the whole object", and canonical proto-JSON omits an
        # empty scalar — so the wire form of a root-pointer entry carries no `path`
        # key at all. The generated model defaults `path` to "" rather than None,
        # and model_dump only drops None, so passing "" through would emit a member
        # Go omits. Map empty -> None here (this repo's proto3 "unpopulated"), which
        # is the exact inverse of the read side normalizing absent -> "".
        extra = {
            "field_errors": [
                {"path": fe.get("path") or None, "error": fe["error"]} for fe in field_errors
            ]
        }
    return _reason_detail(domain, message, "registration_failure", reason, extra)


def dispute_failure_detail(domain: str, message: str, reason: DisputeFailureReason) -> ErrorDetail:
    """Build an ErrorDetail carrying a typed DisputeFailureReason.

    Python peer of Go ``helpers.DisputeFailureDetail`` (DisputeTransaction filing
    refused).
    """
    return _reason_detail(domain, message, "dispute_failure", reason)


def domain_verification_failure_detail(
    domain: str, message: str, reason: DomainVerificationFailureReason
) -> ErrorDetail:
    """Build an ErrorDetail carrying a typed DomainVerificationFailureReason.

    Python peer of Go ``helpers.DomainVerificationFailureDetail`` (domain
    verification failed).
    """
    return _reason_detail(domain, message, "domain_verification_failure", reason)


def usage_report_rejection_detail(
    domain: str, message: str, reason: UsageReportRejectionReason
) -> ErrorDetail:
    """Build an ErrorDetail carrying a typed UsageReportRejectionReason.

    Python peer of Go ``helpers.UsageReportRejectionDetail`` (ReportUsage filing
    rejected).
    """
    return _reason_detail(domain, message, "usage_report_rejection", reason)


def request_auth_failure_detail(
    domain: str, message: str, reason: RequestAuthFailureReason
) -> ErrorDetail:
    """Build an ErrorDetail carrying a typed RequestAuthFailureReason.

    Python peer of Go ``helpers.RequestAuthFailureDetail`` (the RFC 9421 HTTP
    message signature on an RPC request failed verification).
    """
    return _reason_detail(domain, message, "request_auth_failure", reason)
