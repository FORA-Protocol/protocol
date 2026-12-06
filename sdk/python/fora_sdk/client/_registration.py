"""The account verbs: register, and read an account's status.

They route like a usage report, not like discovery. Split from :mod:`fora_sdk.client._verbs`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from wire.models import (
    GetAccountStatusRequest,
    GetAccountStatusResponse,
    RegisterRequest,
    RegisterResponse,
    RegistrationFailureReason,
)

from fora_sdk._hostref import _is_invalid_host_refusal
from fora_sdk.errordetail import registration_failure_detail
from fora_sdk.regschema import check_registration_data
from fora_sdk.resolvers import (
    ExchangeNotPermittedError,
    ManifestNotExchangeError,
    ManifestUnusableError,
    WellKnownRequirementsReader,
)

from ._call import (
    RawBody,
)
from ._fields import _str_field
from ._planning import (
    ClientConfig,
    Plan,
    RequestMessage,
    _plan_raw_routed,
    _plan_routed_keyless,
    _require_recipient,
    _Routed,
    _stamp_ver,
    decode_answer,
)
from .errors import CallError, CallErrorFields, CallErrorKind, malformed, not_sent

if TYPE_CHECKING:
    from ._call import Answer

# ---------------------------------------------------------------------------
# account setup: register / get account status
#
# They route like a usage report, not like discovery. An account is per-Exchange,
# and which Exchange is the agent's choice PER CALL: a target routinely arrives at
# runtime — a denial names where to register — rather than from configuration.
#
# Neither message carries an idempotency key, so neither verb takes one.
# ---------------------------------------------------------------------------

#: The ErrorDetail domain for a refusal THIS CLIENT computed, before anything was sent.
#: It names the failing surface, which here is the client's own tier: the Exchange never
#: saw the request, so naming it would attribute a local verdict to a party that reached
#: none. The naming rule the value follows — a Service suffix for an RPC service that
#: exists in the contract, a bare noun for a tier that does not — is recorded on the Go
#: oracle's ``edgeErrorDomain``, beside ``_EDGE_ERROR_DOMAIN``'s twin.
_CLIENT_ERROR_DOMAIN = "fora.v1.Client"


def plan_register(cfg: ClientConfig, request: RequestMessage) -> Plan:
    """Assemble a registration for the Exchange the request names.

    The caller's identity is the request SIGNATURE. Nothing in the message says who is
    registering, and the business payload is not an identity claim.

    Four bounds on ``registration_data`` are checked before anything is signed, in the
    order the contract fixes, because a limit that exists to stop work belongs before the
    work it would stop — including before the manifest read.

    ``terms_digest`` is filled only when the caller left it ABSENT, from a freshly fetched
    manifest, and the payload is pre-checked against the schema that manifest publishes. A
    caller that sets the field is managing its own requirements and gets neither.

    A schema this SDK refuses never becomes a local veto: refusing locally and declining
    to send would turn a rule about reading a third party's document into a denial of
    service against the caller's own user, so an unusable schema is skipped and the
    Exchange decides.
    """
    op = "register"
    if isinstance(request, RawBody):
        return _plan_raw_routed(cfg, op, "Register", request)
    sent = _stamp_ver(op, request, model=RegisterRequest, strict_requests=cfg.strict_requests)
    _require_recipient(op, _str_field(sent, "exchange"))
    data = sent.get("registration_data")
    verdict = check_registration_data(data if isinstance(data, dict) else None)
    if verdict != "accepted":
        raise malformed(op, f"registration_data: {verdict}")
    if sent.get("terms_digest") is None:
        _apply_registration_requirements(cfg, op, sent)
    return _plan_routed_keyless(cfg, _Routed(op, RegisterRequest, "Register"), sent)


def finish_register(plan: Plan, answer: Answer) -> RegisterResponse:
    return decode_answer(plan, answer, RegisterResponse)


def plan_get_account_status(cfg: ClientConfig, request: RequestMessage) -> Plan:
    """Assemble a status read for the Exchange the request names.

    The request carries no field identifying the caller — the Exchange resolves the
    account from the verified signature — so ``exchange`` is the only thing that says
    which account is being asked about.

    Safe to call in a loop. The request has no varying field, but every request
    signature carries a fresh RFC 9421 nonce, so two calls to the same Exchange inside
    one wall-clock second still sign different bytes and a peer screening replays on
    (key id, signature) accepts both.
    """
    op = "get account status"
    if isinstance(request, RawBody):
        return _plan_raw_routed(cfg, op, "GetAccountStatus", request)
    sent = _stamp_ver(
        op, request, model=GetAccountStatusRequest, strict_requests=cfg.strict_requests
    )
    _require_recipient(op, _str_field(sent, "exchange"))
    return _plan_routed_keyless(cfg, _Routed(op, GetAccountStatusRequest, "GetAccountStatus"), sent)


def finish_get_account_status(plan: Plan, answer: Answer) -> GetAccountStatusResponse:
    return decode_answer(plan, answer, GetAccountStatusResponse)


def _apply_registration_requirements(cfg: ClientConfig, op: str, sent: dict[str, Any]) -> None:
    """Read what the Exchange asks of a registration and apply it to the request.

    A failed READ refuses the registration rather than sending without a digest. Guessing
    here is not the cautious option: an Exchange that publishes a digest refuses a
    registration that omits one, so sending anyway trades a local failure the caller can
    act on for a remote one it cannot.
    """
    # Both client facades fill this in at construction, so the fallback is only for a
    # caller driving the plan functions directly. It builds a transport per call, which
    # is why the clients do not go through it.
    reader = cfg.registration_requirements
    if reader is None:
        reader = WellKnownRequirementsReader()
    exchange = _str_field(sent, "exchange")
    try:
        reqs = reader.resolve_registration_requirements(exchange)
    # Every verdict this seam admits. The SDK's own reader raises all three itself —
    # the middle two for the document it was handed, and ManifestUnusableError for a
    # version it cannot classify — and an INJECTED reader stricter than it reaches the
    # same three. Only the invalid-host refusal is normally out of reach here, because
    # the verb's own recipient check runs that rule first. Calling any of them
    # retryable would have a caller retry a verdict.
    except (
        ExchangeNotPermittedError,
        ManifestNotExchangeError,
        ManifestUnusableError,
    ) as exc:
        # A value this deployment or the Exchange refused is FINAL; anything else is a
        # transport failure worth retrying. The same split the routing tier makes, so a
        # caller branches on one taxonomy whichever check declined.
        raise not_sent(op, str(exc)) from exc
    except CallError:
        raise
    except Exception as exc:
        if _is_invalid_host_refusal(exc):
            raise not_sent(op, str(exc)) from exc
        raise CallError(kind=CallErrorKind.UNREACHABLE, op=op, cause=exc) from exc
    if reqs.terms_digest is not None:
        sent["terms_digest"] = reqs.terms_digest
    # A None validator means "nothing to enforce", which is the behaviour the contract
    # requires both when the Exchange publishes no schema and when it publishes one this
    # SDK refused. One branch, deliberately.
    data = sent.get("registration_data")
    fails = reqs.schema.validate(data if isinstance(data, dict) else None) if reqs.schema else []
    if fails:
        # An empty path addresses the whole object, which is how a missing required
        # member and every other whole-object failure is reported. Rendering a bare
        # ": ..." there would read as a member with no name.
        named = "; ".join(
            f"{p}: {f.get('error', '')}" if (p := f.get("path", "")) else f.get("error", "")
            for f in fails
        )
        # The failures travel as a typed detail, not only as prose. An Exchange attaches
        # this same list when it refuses the same payload, so a consumer that renders one
        # refusal renders both, and nothing has to parse the members back out of a
        # sentence.
        raise CallError(
            kind=CallErrorKind.MALFORMED,
            op=op,
            fields=CallErrorFields(
                detail=registration_failure_detail(
                    _CLIENT_ERROR_DOMAIN,
                    "registration_data does not match the published data_schema",
                    RegistrationFailureReason.REGISTRATION_FAILURE_REASON_INVALID_REGISTRATION_DATA,
                    fails,
                )
            ),
            cause=f"registration_data does not match the schema {exchange} publishes: {named}",
        )
