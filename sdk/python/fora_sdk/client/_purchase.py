"""Building a purchase: the TransactionRequest every purchase verb sends, and the local
refusals that stop one before anything is signed or sent.

The verbs that buy (``execute`` and ``BrokerClient.execute``) differ in which offers they
admit and where the request goes, never in how the request is built, so the building and
the checks live here once. Each refusal is MALFORMED (no signer: NOT_SIGNABLE) and carries a
``RefusalError`` naming its token, as the Go oracle's do; here that RefusalError is both the
error's ``cause`` and its ``__cause__``. The purchase-refusal corpus records them.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, TypeAlias

from fora_sdk._hostref import _redact_userinfo as redact_userinfo
from fora_sdk.core import ACCEPTANCE_SIGNATURE_ALGORITHM, VerifiedOffer
from fora_sdk.hosts import check_audience
from fora_sdk.idempotency import generate_idempotency_key
from fora_sdk.refusal import RefusalError
from fora_sdk.wba import check_https_origin
from fora_sdk.wire import ProtocolVersion

from ._fields import _str_field
from .errors import CallError, CallErrorKind, malformed

if TYPE_CHECKING:
    from collections.abc import Callable

    from fora_sdk.signing_transport import SigningTransport

    from ._planning import ClientConfig


def _refused(op: str, reason: str, message: str, cause: BaseException | None = None) -> CallError:
    """A purchase's local refusal: MALFORMED, nothing sent, the reason named by its token
    from the conformance vocabulary (the Go oracle's tokens). The RefusalError is both the
    error's ``cause`` and its ``__cause__``, as ``raise ... from`` sets it, so a traceback
    shows the refusal and a walk of the ``__cause__`` chain finds the token."""
    refusal = RefusalError(reason, message, cause)
    err = malformed(op, refusal)
    err.__cause__ = refusal
    return err


#: A verb's own rule on the offers it accepts, run on their wire forms.
_Admit: TypeAlias = "Callable[[str, list[dict[str, Any]]], None]"
#: A verb's own rule on the requester, given the signer's Signature-Agent.
_Vet: TypeAlias = "Callable[[str, dict[str, Any], str], None]"


def _admit_configuration(
    cfg: ClientConfig, op: str, vet: _Vet | None
) -> tuple[SigningTransport, dict[str, Any]]:
    """Run the checks on the client's own configuration: a signer, a named requester, and
    the verb's rule on the requester, which reads the requester and the signer's
    Signature-Agent and so runs after both are checked."""
    if cfg.signer is None:
        # NOT_SIGNABLE, matching what fetch answers for the same missing holder: a caller
        # branching on the kind sees one condition under one class, whichever verb met it
        # first.
        refusal = RefusalError(
            "no_signer",
            "no signer configured; a purchase carries a detached acceptance signed "
            "with the agent's own key — the same key the request is signed with",
        )
        raise CallError(CallErrorKind.NOT_SIGNABLE, op, cause=refusal) from refusal
    if cfg.requester is None:
        raise _refused(
            op,
            "no_requester",
            "no requester configured; the party that sells resolves who is buying",
        )
    _require_named_requester(op, cfg.requester)
    if vet is not None:
        vet(op, cfg.requester, cfg.signer.signature_agent)
    return cfg.signer, cfg.requester


def _admit_offers(op: str, offers: list[VerifiedOffer], admit: _Admit) -> list[dict[str, Any]]:
    """Run every check on the offers of a purchase: the list is not empty, each item carries
    an offer, the verb's own rule, and each offer carries a signature; the checks that read
    an offer's fields run after the check that each item carries one. Returns the offers'
    wire forms, one copy each.

    An item carries an offer when it is a ``VerifiedOffer`` whose offer is a ``dict``;
    anything else (``None`` from ``RejectedOffer(None, ...).unsafe()``, a value that is not
    an offer, or an item that is not a VerifiedOffer at all) carries none, the counterpart
    of the Go oracle's zero ``VerifiedOffer``.
    """
    if not offers:
        raise _refused(op, "no_offers", "no offers to buy")
    wires: list[dict[str, Any]] = []
    for i, item in enumerate(offers):
        if not isinstance(item, VerifiedOffer):
            raise _refused(op, "no_offer", f"item {i} is not a VerifiedOffer the core minted")
        wire = item.offer
        if not isinstance(wire, dict):
            raise _refused(
                op,
                "no_offer",
                f"item {i} carries no offer; a VerifiedOffer comes from Verifier.sort or "
                "RejectedOffer.unsafe, and one minted from no offer carries none",
            )
        wires.append(wire)
    admit(op, wires)
    for i, wire in enumerate(wires):
        # An acceptance floating free of a concrete offer is meaningless, and an unsigned
        # offer is reachable here: Mode.OFF and RejectedOffer.unsafe() both mint a
        # VerifiedOffer without a signature check.
        offer_sig = wire.get("signature")
        if not isinstance(offer_sig, str) or offer_sig == "":
            raise _refused(op, "unsigned_offer", f"cannot accept an unsigned offer (item {i})")
    return wires


def _build_transaction(
    cfg: ClientConfig,
    op: str,
    offers: list[VerifiedOffer],
    idempotency_key: str | None,
    admit: _Admit,
    vet: _Vet | None = None,
) -> dict[str, Any]:
    """Build and sign the TransactionRequest every purchase verb sends.

    Each item reflects its signed Offer back exactly as received at discovery and carries the
    agent's detached acceptance of that one offer. The request acceptance over the complete
    ordered set is attached when every offer names its Exchange; an item without one cannot
    appear in that payload, which requires a recipient per item. Every acceptance covers the
    offer, the requester and the idempotency key, so a retry that pins the same key
    reproduces byte-identical acceptance bytes. That is the deliberate-replay semantic, not
    an accident.

    The purchase verbs make all their own checks here, for every verb, so each check has
    one implementation: on the configuration they read (``_admit_configuration``), then on
    the offers (``_admit_offers``). The call can still be refused locally afterwards
    without a ``RefusalError``: on a direct purchase, for example, the signing transport
    refuses a Signature-Agent the signer cannot use, as for every signed call, with a
    ``SignatureProfileError`` (a Broker purchase reads that value here first, so it is
    refused with its token), and ``validate_request`` refuses a built request that fails
    its schema. Which check runs first is not part of the contract: an input with several
    faults may be refused for any of them, unless one check needs another's result.
    """
    signer, requester = _admit_configuration(cfg, op, vet)
    wires = _admit_offers(op, offers, admit)
    offer_sigs: list[str] = [wire["signature"] for wire in wires]
    key = idempotency_key or generate_idempotency_key()
    requester_id = _str_field(requester, "id")
    requester_domain = _str_field(requester, "domain")
    request_items = [
        (sig, _str_field(w, "exchange")) for sig, w in zip(offer_sigs, wires, strict=True)
    ]
    items: list[dict[str, Any]] = []
    request_acceptance: dict[str, Any] | None = None
    try:
        for wire, offer_sig in zip(wires, offer_sigs, strict=True):
            signature, _algorithm = signer.sign_offer_acceptance(
                offer_sig=offer_sig,
                requester_id=requester_id,
                requester_domain=requester_domain,
                idempotency_key=key,
            )
            items.append(
                {
                    "offer": wire,
                    "agent_acceptance": {
                        "signature": signature,
                        "signature_algorithm": ACCEPTANCE_SIGNATURE_ALGORITHM,
                    },
                }
            )
        if all(exchange != "" for _sig, exchange in request_items):
            request_signature, _request_algorithm = signer.sign_request_acceptance(
                items=request_items,
                requester_id=requester_id,
                requester_domain=requester_domain,
                idempotency_key=key,
            )
            request_acceptance = {
                "payload": {
                    "items": [
                        {"offer_sig": sig, "exchange": exchange} for sig, exchange in request_items
                    ],
                    "requester_id": requester_id,
                    "requester_domain": requester_domain,
                    "idempotency_key": key,
                },
                "signature": request_signature,
                "signature_algorithm": ACCEPTANCE_SIGNATURE_ALGORITHM,
            }
    except Exception as exc:  # custody can fail any way it likes
        raise CallError(CallErrorKind.NOT_SIGNABLE, op, cause=exc) from exc
    # Items-only wire shape: a single offer is the degenerate 1-element items list. The
    # authoritative identity is the reflected offer; the optional top-level offer_id
    # correlation scalar is left unset.
    sent: dict[str, Any] = {
        "ver": ProtocolVersion,
        "idempotency_key": key,
        "requester": requester,
        "items": items,
    }
    if request_acceptance is not None:
        sent["agent_request_acceptance"] = request_acceptance
    return sent


def _require_named_requester(op: str, requester: dict[str, Any]) -> None:
    """Refuse a requester with an empty ``id`` or ``domain`` as MALFORMED.

    Every acceptance a purchase carries names the requester, and the protocol requires both
    fields, so the signer would refuse anyway; refusing here reports the configuration
    fault as MALFORMED rather than as a custody failure (NOT_SIGNABLE).
    """
    for key in ("id", "domain"):
        if _str_field(requester, key) == "":
            raise _refused(
                op,
                "unnamed_requester",
                f"requester.{key} is empty; a purchase's acceptances name the requester, and "
                "both requester.id and requester.domain are required",
            )


def _require_one_exchange(op: str, offers: list[dict[str, Any]]) -> None:
    """Refuse a direct purchase whose offers were issued by more than one Exchange."""
    first = _str_field(offers[0], "exchange")
    for i, wire in enumerate(offers[1:], start=1):
        other = _str_field(wire, "exchange")
        if other != first:
            raise _refused(
                op,
                "mixed_exchanges",
                f"item {i} is issued by {other!r} and item 0 by {first!r}; a direct purchase "
                "goes to one Exchange (buy across Exchanges with BrokerClient.execute)",
            )


def _require_routable(op: str, offers: list[dict[str, Any]]) -> None:
    """Refuse a relayed purchase carrying an offer that names no Exchange: a Broker routes
    each item to the Exchange its offer names."""
    for i, wire in enumerate(offers):
        if _str_field(wire, "exchange") == "":
            raise _refused(
                op,
                "unaddressed_offer",
                f"item {i} names no exchange; a Broker routes each item to the Exchange its "
                "offer names",
            )


def _require_requester_is_signer(op: str, requester: dict[str, Any], signature_agent: str) -> None:
    """Refuse a request whose ``requester.domain`` is not the host of the WBA directory the
    signer signs as.

    A Broker verifies the request signature against the key it resolves from the covered
    Signature-Agent directory and requires ``requester.domain`` to name that directory:
    every Exchange it relays to resolves the agent's acceptance keys from requester.domain.
    The comparison is the recipient-identity rule — exact, case-folded, an explicit :443
    the same as no port. An empty Signature-Agent names no directory, so it fails too. The
    value is read by :func:`fora_sdk.wba.check_https_origin`, the signer's own reader, so a
    value the signer would refuse is refused here, before sending, with its token.
    """
    if signature_agent == "":
        raise _refused(
            op,
            "signature_agent_required",
            "no Signature-Agent configured; a Broker checks that requester.domain names the "
            "directory the request is signed from (set signature_agent on the signer)",
        )
    try:
        check_https_origin(signature_agent)  # the signer's own reader of the value
        host = signature_agent.removeprefix("https://")
        verdict = check_audience(host, _str_field(requester, "domain"))
    except ValueError as exc:
        refusal = RefusalError(
            "signature_agent_not_origin",
            f"signature agent {redact_userinfo(signature_agent)!r} is not a value the signer "
            "accepts, or its host is not a bare domain",
            exc,
        )
        raise malformed(op, refusal) from refusal
    if verdict != "accepted":
        raise _refused(
            op,
            "requester_not_signer",
            f"requester.domain {_str_field(requester, 'domain')!r} is not {host!r}, the host "
            "of the directory this client signs as; a Broker refuses the request "
            "(request_auth_failure SIGNATURE_INVALID)",
        )
