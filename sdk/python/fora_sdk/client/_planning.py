"""What every verb shares to build one request: the client's configuration, the plan it
produces, the envelope stamping, and the routing of a call to its endpoint.

Split from :mod:`fora_sdk.client._verbs`, which holds the verbs themselves.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, TypeVar, cast

from pydantic import BaseModel

from fora_sdk._hostref import _redact_userinfo as redact_userinfo
from fora_sdk.core import (
    Mode,
    StaticOfferKeyResolver,
    Verifier,
)
from fora_sdk.hosts import is_bare_domain
from fora_sdk.idempotency import generate_idempotency_key
from fora_sdk.window import Window
from fora_sdk.wire import ProtocolVersion, to_wire

from ._answer import decode
from ._call import (
    DEFAULT_CALL_TIMEOUT_SEC,
    DEFAULT_MAX_RPC_READ_BYTES,
    BeforeSign,
    RawBody,
    Validation,
    prepare,
    rpc_url,
    validate_request,
)
from ._fields import _str_field
from .errors import malformed, not_sent
from .route import (
    EndpointResolver,
    RegistrationRequirementsReader,
    vet_exchange_endpoint,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from fora_sdk.signing_transport import SigningTransport
    from fora_sdk.window import Window

    from ._call import Answer

EXCHANGE_SERVICE = "fora.v1.ExchangeService"


BROKER_SERVICE = "fora.v1.BrokerService"


#: A request a verb accepts: the generated wire model, the equivalent dict, or a
#: :class:`RawBody` sent exactly as given.
RequestMessage = dict[str, Any] | BaseModel | RawBody


@dataclass
class ClientConfig:
    """Everything a client is built from. Every field is injected; the client owns none."""

    base_url: str
    #: The RFC 9421 request signer. Custody stays with the application.
    signer: SigningTransport | None = None
    #: The agent's own identity. A query and a purchase must name a requester, and a
    #: request without one is refused, so the client stamps it on every query that names
    #: none and on every purchase, where the detached acceptance also binds it. Under
    #: strict validation (the default) a query left with no requester is refused before
    #: it is sent.
    requester: dict[str, Any] | None = None
    #: The fail-closed offer Verifier. Defaults to STRICT with nothing resolvable, so an
    #: unconfigured client rejects every offer rather than surfacing it unchecked.
    verifier: Verifier | None = None
    #: Whether an outbound request is checked against its generated model first.
    #: Orthogonal to offer verification: this one is about the message going out.
    validation: Validation = "strict"
    #: Turns an offer's exchange domain into that Exchange's own advertised origin. Never
    #: configuration — a usage report and a dispute go where the signed offer says.
    endpoint_resolver: EndpointResolver | None = None
    #: Reports what one Exchange asks of a registration — the terms revision submitting
    #: one accepts, and the schema its registration_data must match. The reader it takes
    #: holds no document cache, and that is the point rather than an implementation
    #: detail: the contract requires a registering client to read the terms digest from a
    #: FRESHLY fetched manifest, so an implementation serving it from a cache breaks the
    #: rule the field exists to record. There is deliberately no slot for a digest or a
    #: schema directly — a caller managing its own requirements sets ``terms_digest`` on
    #: the request, which suppresses the read and says so on the message the signature
    #: covers.
    registration_requirements: RegistrationRequirementsReader | None = None
    #: The RFC 9421 freshness window stamped on every outbound REQUEST signature.
    #:
    #: Named here as well as on the signer so the knob sits at the same tier it does in
    #: Go and TypeScript. A deployment with its own freshness policy sets it. It is not
    #: needed for uniqueness: every request signature carries a fresh RFC 9421 nonce, so
    #: two identical requests inside one second still sign to different bytes.
    sign_window: Window | None = None
    #: Mints the X-Request-ID correlation value. ``None`` sends no header.
    request_id: Callable[[], str] | None = None
    #: Called with every request just before it is signed, as an ``httpx.Request``; the
    #: request it returns is what gets signed and sent, and the reply is decoded as usual.
    #: For a test that must send a deliberately altered message through the SDK's own
    #: signer and decoder. The method and URL cannot change, and a header the signer
    #: emits cannot be set: either refuses the call as malformed.
    before_sign: BeforeSign | None = None
    #: Refuse an answer the contract does not describe: an unknown field at any depth, a
    #: field-level rule broken, or a cross-field rule broken. The shape is the published
    #: strict JSON Schema of the response message and the SDK's cross-field rules, so it
    #: is defined once, by the proto. An error answer is checked too: the Connect
    #: envelope may carry only ``code``, ``message`` and ``details``, must name a known
    #: Connect code and carry well-formed details, and every ErrorDetail in it, its binary
    #: ``value`` and its ``debug`` projection alike, must pass the strict ErrorDetail
    #: schema and the cross-field rules. A refusal is MALFORMED with ``code``, ``status``
    #: and ``headers`` kept and no detail. Off by default, because the models accept fields
    #: a newer minor version may add.
    strict: bool = False
    #: The freshness window stamped on a delivery-fetch proof.
    proof_window: Window | None = None
    max_rpc_read_bytes: int = DEFAULT_MAX_RPC_READ_BYTES
    call_timeout_sec: float = DEFAULT_CALL_TIMEOUT_SEC
    content_timeout_sec: float | None = None
    max_content_bytes: int | None = None
    #: Refuse a request the contract does not describe, before it is signed. A verb then
    #: takes only its own generated request model from ``wire.models``, or a
    #: :class:`RawBody`, which is sent exactly as given and never checked: a plain dict,
    #: or a model of another message, is refused as MALFORMED before anything is
    #: resolved, read or sent. The message as stamped, with ``ver``, the configured
    #: ``requester`` and a purchase's reflected offers in it, must then pass the
    #: published strict JSON Schema of the request message and the SDK's cross-field
    #: rules, so an unknown member at any depth is refused and named. Applies whatever
    #: ``validation`` says. Off by default, because a dict is the common way to build a
    #: request and a purchase reflects offers that may carry a member a newer minor
    #: version added. A keyword argument a generated model does not declare is dropped
    #: by the model before the SDK sees it, so that mistake is a type checker's to catch.
    strict_requests: bool = False

    def resolved_verifier(self) -> Verifier:
        if self.verifier is not None:
            return self.verifier
        return _NULL_VERIFIER


_NULL_VERIFIER = Verifier(mode=Mode.STRICT, resolver=StaticOfferKeyResolver(), now=lambda: 0)


@dataclass(frozen=True)
class Plan:
    """One request, ready to send."""

    op: str
    url: str
    body: bytes
    headers: dict[str, str]
    timeout: float
    max_bytes: int
    #: Whether this leg dials a host another party named — an offer-derived Exchange —
    #: and so goes over the address-guarded transport. Mirrors the Go client, which keeps
    #: a second guarded client for exactly these two verbs.
    guarded: bool = False
    #: The caller's message, before any ``before_sign`` hook altered it. Kept so the
    #: finish step can read the query back: the flat fallback's attribution needs the
    #: URIs the caller asked about.
    sent: dict[str, Any] = field(default_factory=dict)
    #: Whether the answer is decoded strictly (``ClientConfig.strict``).
    strict: bool = False


_Model = TypeVar("_Model", bound=BaseModel)


def decode_answer(plan: Plan, answer: Answer, model: type[_Model]) -> _Model:
    """Decode one answer into ``model`` as the plan says, handing every failure built from
    it the answer's header fields."""
    decoded = decode(
        plan.op,
        answer.status,
        answer.body,
        model,
        strict=plan.strict,
        headers=answer.headers,
    )
    return cast("_Model", decoded)  # decode reads any model, so it answers Any


@dataclass(frozen=True)
class _Routed:
    """One manifest-routed verb that carries no idempotency key: its name, its request
    model, and its RPC method."""

    op: str
    model: Any
    method: str


def _plan_routed_keyless(cfg: ClientConfig, verb: _Routed, sent: dict[str, Any]) -> Plan:
    """The routing half every manifest-addressed verb shares, with the envelope already
    stamped by the caller.

    It exists so the order — address, then schema, then the guarded leg — is written
    once. The address is vetted BEFORE the schema: an unroutable recipient is a refusal to
    send, which is a different verdict from a message the server would reject, and the
    caller acts on them differently.
    """
    op = verb.op
    endpoint = vet_exchange_endpoint(cfg.endpoint_resolver, _str_field(sent, "exchange"), op)
    validate_request(op, sent, verb.model, cfg.validation, strict_requests=cfg.strict_requests)
    # The manifest-derived leg, so the guarded transport: the caller named a domain, the
    # manifest it serves named this endpoint, and a signed call now goes there.
    return _plan(cfg, _Route(op, endpoint, EXCHANGE_SERVICE, verb.method), sent, guarded=True)


def _stamp_ver(
    op: str,
    message: dict[str, Any] | BaseModel,
    *,
    model: type[BaseModel],
    strict_requests: bool,
) -> dict[str, Any]:
    sent = _clone(op, message, model=model, strict_requests=strict_requests)
    if _str_field(sent, "ver") == "":
        sent["ver"] = ProtocolVersion
    return sent


def _require_recipient(op: str, exchange: str) -> None:
    """Refuse a request whose recipient is missing or not a bare domain.

    Serves the catalog verbs and the two account verbs, and asks only the SHAPE question.

    The predicate is :func:`is_bare_domain`, the SHAPE rule, not the routing rule
    :func:`is_bare_host`. The only question it answers is whether the value is the form
    the contract admits, which is the protovalidate pattern ``exchange`` carries and the
    same rule the Exchange's own audience check applies on arrival. Whether the value can
    be DIALLED is a separate question with a separate answer: a catalog client is built
    against an address the publisher configured and never asks it, while the account verbs
    resolve this domain through its own manifest and ask it there, under the routing
    predicate. The
    routing predicate is deliberately wider: an underscore, a trailing root dot and a
    bracketed IPv6 literal are all usable hosts and none of them is a value this field may
    hold, so vetting with it would sign and send a request the recipient can only refuse.

    The refused value is redacted before it is named. A reference carrying userinfo is a
    verdict rather than a parse failure, so it would otherwise reach the message below
    verbatim; the routing check next door redacts for the same reason, and a tier that
    echoes is the drift ``_redact_userinfo`` exists to prevent.
    """
    if exchange == "":
        raise not_sent(op, "request names no recipient; set exchange to the Exchange's bare domain")
    if not is_bare_domain(exchange):
        raise not_sent(op, f"exchange {redact_userinfo(exchange)!r} is not a bare domain")


# ---------------------------------------------------------------------------
# Envelope stamping
# ---------------------------------------------------------------------------


def _stamp_discovery(
    op: str,
    message: dict[str, Any] | BaseModel,
    requester: dict[str, Any] | None,
    *,
    model: type[BaseModel],
    strict_requests: bool,
) -> dict[str, Any]:
    """Fill the envelope a DISCOVERY call carries, which is the mutating envelope minus
    the idempotency key: pure discovery buys nothing and changes nothing, so there is no
    action for a key to identify.

    Both fills are only-when-empty. The caller's own value always wins — the message
    crossed a module boundary as an argument, not as a buffer to fill in — and the
    requester is filled because a query must name one, while the client already holds
    that identity.
    """
    sent = _clone(op, message, model=model, strict_requests=strict_requests)
    if not sent.get("ver"):
        sent["ver"] = ProtocolVersion
    if sent.get("requester") is None and requester is not None:
        sent["requester"] = requester
    return sent


def _stamp_envelope(
    op: str,
    message: dict[str, Any] | BaseModel,
    idempotency_key: str | None,
    *,
    model: type[BaseModel],
    strict_requests: bool,
) -> dict[str, Any]:
    """Fill the two envelope fields the protocol requires on a state-mutating call,
    WITHOUT overwriting what the caller already set.

    Fill-when-empty is the whole rule. ``ver`` has a single owner, so the SDK supplies it
    rather than making every caller reach for the constant. The idempotency key is
    REQUIRED and identifies the action rather than the attempt, so a value the caller put
    there is theirs — discarding it would turn each of their retries into a fresh action,
    which is the double-counting the field exists to prevent. A pinned key overrides both.
    """
    sent = _clone(op, message, model=model, strict_requests=strict_requests)
    if not sent.get("ver"):
        sent["ver"] = ProtocolVersion
    on_message = sent.get("idempotency_key")
    sent["idempotency_key"] = (
        idempotency_key
        or (on_message if isinstance(on_message, str) and on_message else None)
        or generate_idempotency_key()
    )
    return sent


def _clone(
    op: str,
    message: dict[str, Any] | BaseModel,
    *,
    model: type[BaseModel],
    strict_requests: bool,
) -> dict[str, Any]:
    """Copy a caller's message so the SDK can stamp its envelope without touching what the
    caller still holds. A deep copy, because the envelope fields are top-level but a
    caller re-using a nested object across calls must not see it change either.

    A generated model is rendered through :func:`to_wire` instead, which already returns
    a fresh object. This is the one point every dict-taking verb passes through, so a
    model and the equivalent dict are serialized the same way exactly once — and so it is
    where ``strict_requests`` refuses anything but the verb's own ``model``, before the
    verb resolves, reads or sends anything."""
    if strict_requests and not isinstance(message, model):
        given = (
            "a plain dict"
            if isinstance(message, dict)
            else f"a value of type {type(message).__name__}"
        )
        raise malformed(
            op,
            f"strict_requests refuses {given}; pass wire.models.{model.__name__}, "
            "or RawBody to send a body exactly as given",
        )
    if isinstance(message, BaseModel):
        return to_wire(message)
    try:
        return copy.deepcopy(dict(message))
    except Exception as exc:  # a message that cannot be copied cannot be sent
        raise malformed(op, exc) from exc


@dataclass(frozen=True)
class _Route:
    """Where one call goes, and what it is called in a failure."""

    op: str
    base_url: str
    service: str
    method: str


def _plan(
    cfg: ClientConfig,
    route: _Route,
    sent: dict[str, Any] | RawBody,
    *,
    guarded: bool = False,
) -> Plan:
    op = route.op
    url = rpc_url(route.base_url, route.service, route.method)
    body, headers = prepare(op, url, sent, cfg)
    return Plan(
        op=op,
        url=url,
        body=body,
        headers=headers,
        timeout=cfg.call_timeout_sec,
        max_bytes=cfg.max_rpc_read_bytes,
        guarded=guarded,
        sent=sent.parsed() if isinstance(sent, RawBody) else sent,
        strict=cfg.strict,
    )


def _plan_raw_routed(cfg: ClientConfig, op: str, method: str, raw: RawBody) -> Plan:
    """A raw call to a manifest-routed verb: the destination is the body's ``exchange``.

    The address a signed call goes to is vetted whatever the message says, so the
    resolution and its address checks run as for any routed call; a body that names no
    usable Exchange has nothing to dial and is refused as not sent.
    """
    endpoint = vet_exchange_endpoint(
        cfg.endpoint_resolver, _str_field(raw.parsed(), "exchange"), op
    )
    return _plan(cfg, _Route(op, endpoint, EXCHANGE_SERVICE, method), raw, guarded=True)
