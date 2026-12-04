"""The six verbs, split into the part that has no IO and the part that reads an answer.

Both faces — the async client and the sync facade — share every line here. What differs
between them is which httpx client carries the bytes, and nothing else; keeping the
protocol in one place is what stops the two drifting into two dialects of the same client.

Each verb is a ``plan_*`` (stamp, check, route, sign — everything up to the send) and a
``finish_*`` (read the answer). The plan is what a face awaits around; the finish is what
it hands back.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from wire.models import (
    BrokerTransactionResponse,
    DiscoveryRequest,
    DiscoveryResponse,
    DisputeRequest,
    DisputeResponse,
    ResourceQuery,
    ResourceResponse,
    TransactionRequest,
    TransactionResponse,
    UsageReport,
    UsageReportResponse,
)

from fora_sdk.core import (
    DiscoveryResult,
    OfferGroupResult,
    VerifiedOffer,
    Verifier,
)
from fora_sdk.wire_canon import from_wire_offer

from ._answer import decode_with_raw
from ._call import (
    RawBody,
    validate_request,
)
from ._planning import (
    BROKER_SERVICE,
    EXCHANGE_SERVICE,
    ClientConfig,
    Plan,
    RequestMessage,
    _plan,
    _plan_raw_routed,
    _plan_routed_keyless,
    _Route,
    _Routed,
    _stamp_discovery,
    _stamp_envelope,
    decode_answer,
)
from ._purchase import (
    _build_transaction,
    _require_one_exchange,
    _require_requester_is_signer,
    _require_routable,
)
from .errors import malformed

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ._call import Answer

# ---------------------------------------------------------------------------
# discover
# ---------------------------------------------------------------------------


def plan_discover(cfg: ClientConfig, query: RequestMessage) -> Plan:
    """Assemble DiscoverResources.

    The query is CLONED before ``ver`` and the requester are filled in, so the message the
    caller built stays untouched — it crossed a module boundary as an argument, not as a
    buffer. Both are filled only when EMPTY: a value the caller set is theirs.

    ``exchange`` is NOT among them: the caller MUST set it to the bare host of the
    Exchange being queried, because the contract requires every addressed request to name
    its recipient. It is left to the caller rather than derived from the base URL on
    purpose — the point of the field is to state whom the SENDER meant, and a value the
    transport filled in from the address it was already dialling would restate the dial
    target instead of checking it.
    """
    op = "discover"
    route = _Route(op, cfg.base_url, EXCHANGE_SERVICE, "DiscoverResources")
    if isinstance(query, RawBody):
        return _plan(cfg, route, query)
    sent = _stamp_discovery(
        op, query, cfg.requester, model=ResourceQuery, strict_requests=cfg.strict_requests
    )
    validate_request(op, sent, ResourceQuery, cfg.validation, strict_requests=cfg.strict_requests)
    return _plan(cfg, route, sent)


def finish_discover(cfg: ClientConfig, plan: Plan, answer: Answer) -> DiscoveryResult:
    msg, raw = decode_with_raw(
        plan.op,
        answer.status,
        answer.body,
        ResourceResponse,
        strict=plan.strict,
        headers=answer.headers,
    )
    return DiscoveryResult(
        # The offers are read from the RAW answer, not the parsed one. A model parse is
        # the GATE — it proves the answer well formed and its field names canonical — but
        # it also NORMALIZES: Pydantic fills every declared default, which adds keys the
        # signer never covered and would make a genuine offer fail verification. A
        # signature covers what the responder sent.
        groups=_discovered_groups(cfg.resolved_verifier(), plan.sent, raw),
        exchange=msg.exchange or "",
        # From the PARSED answer, unlike the offers above, with one member excepted.
        #
        # Nothing here is signed, so the reason the offers are read raw does not reach this
        # field, and the oracle settles what should: Go hands back the decoded message, so a
        # string-spelled int32 arrives as a number and a member the schema does not declare
        # is gone. TypeScript's parse does the same two things. A Python that answered from
        # the wire was the odd one of the three — it handed back "300" where the other two
        # said 300, and kept a vendor key they both dropped.
        #
        # reset_at is the exception because it is the one member the parse cannot return
        # unchanged: Pydantic reads it into a datetime and re-renders it, and that round trip
        # is not the identity — ".123Z" comes back ".123000Z", nanosecond precision is
        # truncated, "+00:00" becomes "Z". TypeScript validates it as a plain string and
        # hands back what it was given, so the peer's own spelling is what the two agree on.
        rate_limit=_rate_limit(msg.rate_limit, raw.get("rate_limit")),
    )


def _discovered_groups(
    verifier: Verifier, query: dict[str, Any], raw: dict[str, Any]
) -> list[OfferGroupResult]:
    """Fold a ResourceResponse's two offer representations into the per-URI form.

    The message carries a grouped list AND a flat one, and the contract says a responder
    populating groups SHOULD leave the flat list empty "to avoid ambiguity" — but a real
    Exchange populates both, the flat list mirroring the grouped offers as a single-URI
    convenience. So the two are read as ALTERNATIVES, never concatenated: concatenating
    would double every offer against such a server, and deduplicating would silently
    accept a responder whose two lists disagree, which is precisely the ambiguity the
    contract forbids.

    Groups win when present. The flat fallback becomes a single group; it carries no URI
    of its own, so it takes the query's only URI when the query named exactly one, and
    none otherwise — the SDK does not invent an attribution the wire did not make.
    """
    groups = raw.get("offer_groups")
    if isinstance(groups, list) and groups:
        return verifier.sort_groups([_canonicalize_group(g) for g in groups])
    flat = raw.get("offers")
    if not isinstance(flat, list) or not flat:
        return []
    uris = query.get("uris")
    uri = uris[0] if isinstance(uris, list) and len(uris) == 1 and isinstance(uris[0], str) else ""
    return [OfferGroupResult(uri=uri, result=verifier.sort(_canonicalize(flat)))]


def _canonicalize(offers: list[Any]) -> list[Any]:
    """Invert the wire emission of each offer before it is verified.

    A FORA Exchange serves proto-JSON with EmitUnpopulated, so a wire offer carries
    zero-valued scalars, empty repeateds, null messages and ``*_UNSPECIFIED`` enums that
    the SIGNED form does not — the signature covers the omit-unpopulated rendering.
    Verifying the wire object as-is would fail every genuine offer, which is a fail-closed
    direction but the wrong answer. ``from_wire_offer`` is the schema-aware inversion,
    byte-parity-pinned against the Go oracle; a field newer than its pinned model is kept
    verbatim, so an offer this SDK cannot reconstruct still verifies FALSE rather than
    being waved through.

    The verified value is therefore the CANONICAL offer, which is what execute reflects
    back: the Exchange verifies the presented bytes and re-renders them canonically either
    way, so reflecting the canonical form is the same statement with none of the wire
    emission's noise.
    """
    return [from_wire_offer(o) if isinstance(o, dict) else o for o in offers]


def _canonicalize_group(group: Any) -> Any:
    """Apply the inversion to one group's offers, leaving its URI and typed reasons
    untouched."""
    if not isinstance(group, dict):
        return group
    offers = group.get("offers")
    if not isinstance(offers, list):
        return group
    return {**group, "offers": _canonicalize(offers)}


# ---------------------------------------------------------------------------
# resolve (Broker)
# ---------------------------------------------------------------------------


def plan_resolve(cfg: ClientConfig, request: RequestMessage) -> Plan:
    """Assemble the Broker's Resolve.

    It carries no idempotency key. Pure discovery buys nothing and changes nothing, so
    there is nothing for a server to deduplicate — the request message has no such field.
    """
    op = "resolve"
    if isinstance(request, RawBody):
        return _plan(cfg, _Route(op, cfg.base_url, BROKER_SERVICE, "Resolve"), request)
    sent = _stamp_discovery(
        op, request, cfg.requester, model=DiscoveryRequest, strict_requests=cfg.strict_requests
    )
    # Refused locally rather than sent: a Broker resolves the calling agent from the
    # requester and declines a request that names none, so this is a verdict the client
    # already knows, and naming the remedy beats relaying "requester required" from a
    # round trip away. execute refuses the same way.
    if sent.get("requester") is None:
        raise malformed(op, "no requester configured; a Broker resolves who is asking")
    validate_request(
        op, sent, DiscoveryRequest, cfg.validation, strict_requests=cfg.strict_requests
    )
    return _plan(cfg, _Route(op, cfg.base_url, BROKER_SERVICE, "Resolve"), sent)


def finish_resolve(cfg: ClientConfig, plan: Plan, answer: Answer) -> DiscoveryResult:
    """Read the Broker's answer.

    Every returned offer is verified through the SAME fail-closed Verifier discover uses —
    not a second verification path. Broker-relayed offers are precisely the case that rule
    exists for: the Broker forwards offers it did not mint, and an unverified relay can
    steer an agent's selection with doctored terms that only fail later, at the purchase.

    A resolve that finds nothing is a SUCCESSFUL answer carrying a typed reason, not a
    failure.
    """
    msg, raw = decode_with_raw(
        plan.op,
        answer.status,
        answer.body,
        DiscoveryResponse,
        strict=plan.strict,
        headers=answer.headers,
    )
    groups = raw.get("offer_groups")
    return DiscoveryResult(
        groups=cfg.resolved_verifier().sort_groups(
            [_canonicalize_group(g) for g in groups] if isinstance(groups, list) else []
        ),
        absence_reason=msg.absence_reason.value if msg.absence_reason is not None else None,
        # A DiscoveryResponse names no single Exchange and carries no rate-limit signal —
        # each offer carries its own issuing domain instead.
        exchange="",
    )


# ---------------------------------------------------------------------------
# execute
# ---------------------------------------------------------------------------


def plan_execute(
    cfg: ClientConfig,
    offer: VerifiedOffer | Sequence[VerifiedOffer] | RawBody,
    idempotency_key: str | None,
) -> Plan:
    """Assemble ExecuteTransaction for one VERIFIED offer, or several issued by ONE Exchange.

    It accepts ONLY VerifiedOffers — the construction token is module-private to the core,
    so a rejected offer or a raw parsed one cannot be passed. A per-call idempotency key is
    minted fresh unless one is pinned. It builds the whole TransactionRequest, so it also
    stamps ``ver`` from ProtocolVersion — the caller neither supplies nor overrides it.

    Several offers must all name the same Exchange: a direct purchase goes to one Exchange,
    and an Exchange refuses a request carrying an item addressed to anyone else, so a mixed
    set is refused here. Buying across Exchanges in one call is ``BrokerClient.execute``.
    """
    op = "execute"
    if isinstance(offer, RawBody):
        return _plan(cfg, _Route(op, cfg.base_url, EXCHANGE_SERVICE, "ExecuteTransaction"), offer)
    offers = [offer] if isinstance(offer, VerifiedOffer) else list(offer)
    sent = _build_transaction(cfg, op, offers, idempotency_key, _require_one_exchange)
    validate_request(
        op, sent, TransactionRequest, cfg.validation, strict_requests=cfg.strict_requests
    )
    return _plan(cfg, _Route(op, cfg.base_url, EXCHANGE_SERVICE, "ExecuteTransaction"), sent)


def plan_broker_execute(
    cfg: ClientConfig, offers: Sequence[VerifiedOffer] | RawBody, idempotency_key: str | None
) -> Plan:
    """Assemble the Broker's ExecuteTransaction: one purchase across any number of Exchanges.

    The request is the one a direct purchase sends — every item with the agent's detached
    acceptance, one request acceptance over the complete ordered set — and the Broker
    re-packages it into one sub-request per Exchange, signed with its own key, carrying the
    agent's acceptances unchanged.

    Refused here, with nothing sent: no signer (NOT_SIGNABLE); no requester, or one with an
    empty ``id`` or ``domain``; no Signature-Agent on the signer, one that names no usable
    host, or a ``requester.domain`` that is not the host of the directory the signer signs
    as; no offers, an item that carries no offer, an offer naming no exchange, an unsigned
    offer (all MALFORMED), each with a ``RefusalError`` cause naming its token. Which one a
    request with several faults gets is not part of the contract. The ``requester.domain``
    check mirrors the Broker's own (``request_auth_failure`` SIGNATURE_INVALID).
    """
    op = "broker execute"
    if isinstance(offers, RawBody):
        return _plan(cfg, _Route(op, cfg.base_url, BROKER_SERVICE, "ExecuteTransaction"), offers)
    sent = _build_transaction(
        cfg, op, list(offers), idempotency_key, _require_routable, _require_requester_is_signer
    )
    validate_request(
        op, sent, TransactionRequest, cfg.validation, strict_requests=cfg.strict_requests
    )
    return _plan(cfg, _Route(op, cfg.base_url, BROKER_SERVICE, "ExecuteTransaction"), sent)


def finish_broker_execute(plan: Plan, answer: Answer) -> BrokerTransactionResponse:
    """Read the Broker's combined answer.

    An Exchange that refused the Broker's whole sub-request is NOT a failure here: the call
    succeeds, and each affected item carries the refusal in ``refusal`` while the other
    Exchanges' items come back unchanged. A refusal whose code is ``unavailable`` or
    ``deadline_exceeded`` leaves the item's outcome unknown — the Exchange may have bought
    it before the answer was lost — and ``totals`` does not count it; retry the same
    request with the same idempotency key to settle it, through this Broker, another one
    or directly: each Exchange scopes the key to the agent whatever the route. Only the
    Broker's own refusals raise.
    """
    return decode_answer(plan, answer, BrokerTransactionResponse)


def finish_execute(plan: Plan, answer: Answer) -> TransactionResponse:
    """Read the Exchange's answer."""
    return decode_answer(plan, answer, TransactionResponse)


# ---------------------------------------------------------------------------
# reportUsage and dispute — the offer-derived leg
# ---------------------------------------------------------------------------


def plan_report_usage(
    cfg: ClientConfig, report: RequestMessage, idempotency_key: str | None
) -> Plan:
    """Assemble a usage report for the Exchange that ISSUED the offer — never through a
    Broker, and never to an address from configuration.

    The destination comes off the report itself: ``exchange`` carries the offer's signed
    exchange domain, and the endpoint is then resolved from that Exchange's own well-known
    manifest. Reading it off the message rather than taking it as an argument is what
    makes the rule structural — there is no parameter a configured origin could be passed
    as, so it cannot become the default by anyone's convenience.

    The report is CLONED before ``ver`` and the idempotency key are stamped. The key
    identifies the REPORT, not the attempt: a fresh one is minted only when the caller
    supplied none, because an application that mints its own key for its own dedup would
    otherwise have it silently discarded and see every retry counted as a second report.
    """
    return _plan_offer_derived(
        cfg,
        _OfferDerived("report usage", UsageReport, "ReportUsage"),
        report,
        idempotency_key,
    )


def finish_report_usage(plan: Plan, answer: Answer) -> UsageReportResponse:
    return decode_answer(plan, answer, UsageReportResponse)


def plan_dispute(cfg: ClientConfig, request: RequestMessage, idempotency_key: str | None) -> Plan:
    """Assemble a dispute for the issuing Exchange, over the same vetted routing a usage
    report takes.

    The dispute chain is a structural invariant: an agent must have filed a usage report
    and received a report_id before it can dispute, so ``report_id`` and
    ``transaction_id`` both name links the Exchange already holds.
    """
    return _plan_offer_derived(
        cfg,
        _OfferDerived("dispute", DisputeRequest, "DisputeTransaction"),
        request,
        idempotency_key,
    )


def finish_dispute(plan: Plan, answer: Answer) -> DisputeResponse:
    return decode_answer(plan, answer, DisputeResponse)


@dataclass(frozen=True)
class _OfferDerived:
    """One offer-derived verb: its name, its request model, and its RPC method."""

    op: str
    model: Any
    method: str


def _plan_offer_derived(
    cfg: ClientConfig,
    verb: _OfferDerived,
    message: RequestMessage,
    idempotency_key: str | None,
) -> Plan:
    # Discovery and execute keep the plain transport, because their address is the
    # operator's own configuration. The same split the Go client makes.
    if isinstance(message, RawBody):
        return _plan_raw_routed(cfg, verb.op, verb.method, message)
    sent = _stamp_envelope(
        verb.op,
        message,
        idempotency_key,
        model=verb.model,
        strict_requests=cfg.strict_requests,
    )
    return _plan_routed_keyless(cfg, _Routed(verb.op, verb.model, verb.method), sent)


def _rate_limit(parsed: Any, wire: Any) -> dict[str, Any] | None:
    """The decoded rate-limit standing, spelling reset_at the way the peer did.

    Every other member comes from the parse, which is what the other two SDKs answer with:
    an int32 the peer spelled as a string arrives as a number, and a member the schema does
    not declare is gone. reset_at is taken from the wire because it is the only one the
    parse cannot hand back unchanged.

    The wire value is only used when it is a string, which the parse has already proved
    well formed — a shape that disagrees with its own parsed twin does not get to decide
    what this field says.
    """
    if parsed is None:
        return None
    standing: dict[str, Any] = parsed.model_dump(mode="json")
    sent = wire.get("reset_at") if isinstance(wire, dict) else None
    if isinstance(sent, str):
        standing["reset_at"] = sent
    return standing
